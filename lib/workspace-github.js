import { publishEvidence } from './github-checks.js';
import { Router } from 'express';
import { randomUUID } from 'node:crypto';
import { query, transaction } from './database.js';
import { seal, unseal } from './settings.js';
import { token, digest } from './security.js';
import { requireOtp } from './otp.js';
import { authorizationRequest, github, githubId, memberConfig, problem, repositoryName } from './member-github.js';
import { savedRepositories, rememberRepository } from './repository-store.js';

function pageNumber(value = '1') {
  if (typeof value !== 'string' || !/^[1-9]\d{0,4}$/.test(value)) throw problem('Choose a valid results page.');
  return Number(value);
}

const staleAuthorization = () => problem('This authorization expired or has already been used. Start again from Repositories.', 409);

export function workspaceGitHub(throttle, { provider = github, configuration = memberConfig } = {}) {
  const router = Router();
  async function setup() {
    const config = await configuration();
    if (!config) throw problem('An administrator must configure member access in GitHub settings first.', 409);
    return config;
  }

  async function protect(req, res, purpose) {
    const [user] = await query('SELECT id,email,password_hash FROM users WHERE id=?', [req.user.id]);
    return requireOtp(req, res, user, purpose, throttle);
  }

  async function grantFor(owner) {
    const config = await setup();
    return transaction(async q => {
      const [row] = await q('SELECT * FROM github_member_links WHERE user_id=? AND client_id=? FOR UPDATE', [owner, config.clientId]);
      if (!row) throw problem('Connect your GitHub account to continue.', 409);
      let credential = unseal(row.credential);
      if (credential.expires && credential.expires <= Date.now() + 60000) {
        if (!credential.refresh || (credential.refreshExpires && credential.refreshExpires <= Date.now()))
          throw problem('Reconnect your GitHub account to renew access.', 409);
        // A refresh rotates the GitHub credential. Only one request may perform it at a time.
        credential = await provider.refresh(config, credential.refresh);
        await q('UPDATE github_member_links SET credential=? WHERE user_id=? AND link_id=?', [seal(credential), owner, row.link_id]);
      }
      return { access: credential.access, id: row.link_id };
    });
  }

  async function withAccess(owner, operation) {
    const grant = await grantFor(owner);
    try {
      const result = await operation(grant);
      const [active] = await query('SELECT link_id FROM github_member_links WHERE user_id=? AND link_id=?', [owner, grant.id]);
      if (!active) throw problem('The GitHub connection changed. Refresh and try again.', 409);
      return result;
    } catch (error) {
      if (error.revoked) {
        // An earlier access token can receive 401 just after a concurrent refresh.
        await transaction(async q => {
          const [row] = await q('SELECT credential FROM github_member_links WHERE user_id=? AND link_id=? FOR UPDATE', [owner, grant.id]);
          if (row && unseal(row.credential).access === grant.access)
            await q('DELETE FROM github_member_links WHERE user_id=? AND link_id=?', [owner, grant.id]);
        });
      }
      throw error;
    }
  }

  router.get('/', async (req, res) => {
    const config = await configuration();
    const [row] = await query('SELECT github_login,client_id FROM github_member_links WHERE user_id=?', [req.user.id]);
    res.json({ available: Boolean(config), login: config && row?.client_id === config.clientId ? row.github_login : null,
      installURL: config ? 'https://github.com/apps/' + config.slug + '/installations/new' : null,
      repositories: await savedRepositories(req.user.id) });
  });

  router.post('/start', async (req, res) => {
    const config = await setup();
    if (!await protect(req, res, 'github-link')) return;
    await throttle('github-start:' + req.user.id, 12);
    const state = token();
    const { verifier, url } = authorizationRequest(config.clientId, state);
    await transaction(async q => {
      await q('SELECT id FROM users WHERE id=? FOR UPDATE', [req.user.id]);
      await q('DELETE FROM github_member_states WHERE user_id=?', [req.user.id]);
      await q(`INSERT INTO github_member_states(state_hash,user_id,session_id,client_id,verifier,expires_at)
        VALUES(?,?,?,?,?,DATE_ADD(UTC_TIMESTAMP(),INTERVAL 10 MINUTE))`,
        [digest(state), req.user.id, req.session.id, config.clientId, seal(verifier)]);
    });
    res.json({ authorizeURL: url });
  });

  router.post('/cancel', async (req, res) => {
    const { state } = req.body;
    if (typeof state !== 'string' || !/^[a-f0-9]{64}$/.test(state))
      throw problem('Invalid authorization response. Return to Repositories.');
    await query('DELETE FROM github_member_states WHERE state_hash=? AND user_id=? AND session_id=?',
      [digest(state), req.user.id, req.session.id]);
    res.sendStatus(204);
  });

  router.post('/complete', async (req, res) => {
    const { state, code } = req.body;
    if (typeof state !== 'string' || !/^[a-f0-9]{64}$/.test(state) || typeof code !== 'string' || !/^[a-z\d_-]{1,256}$/i.test(code))
      throw problem('Invalid authorization response. Start again from Repositories.');
    const owner = req.user.id, session = req.session.id, config = await setup();
    const key = [digest(state), owner, session, config.clientId];
    const where = 'state_hash=? AND user_id=? AND session_id=? AND client_id=? AND expires_at>UTC_TIMESTAMP()';
    // Claim before exchange. Retain the claimed row until commit so a new start or disconnect cancels an in-flight callback.
    const verifier = await transaction(async q => {
      const [row] = await q('SELECT verifier FROM github_member_states WHERE ' + where + ' AND claimed=FALSE FOR UPDATE', key);
      if (!row) throw staleAuthorization();
      await q('UPDATE github_member_states SET claimed=TRUE WHERE state_hash=?', [key[0]]);
      return unseal(row.verifier);
    });
    try {
      const credential = await provider.exchange(config, code, verifier);
      const person = await provider.identity(credential.access);
      if ((await setup()).clientId !== config.clientId) throw staleAuthorization();
      await transaction(async q => {
        await q('SELECT id FROM users WHERE id=? FOR UPDATE', [owner]);
        const [activeSession] = await q(`SELECT id FROM sessions WHERE id=? AND user_id=? AND expires_at>UTC_TIMESTAMP()
          AND last_seen>DATE_SUB(UTC_TIMESTAMP(),INTERVAL 30 MINUTE) FOR UPDATE`, [session, owner]);
        const consumed = await q('DELETE FROM github_member_states WHERE ' + where + ' AND claimed=TRUE', key);
        if (!activeSession || !consumed.affectedRows) throw staleAuthorization();
        const [linked] = await q('SELECT github_account_id,client_id FROM github_member_links WHERE user_id=? FOR UPDATE', [owner]);
        if (linked?.client_id === config.clientId && linked.github_account_id !== person.id)
          throw problem('Disconnect your current GitHub account before choosing a different one.', 409);
        await q(`INSERT INTO github_member_links(user_id,link_id,client_id,github_account_id,github_login,credential)
          VALUES(?,?,?,?,?,?) ON DUPLICATE KEY UPDATE link_id=VALUES(link_id),client_id=VALUES(client_id),
          github_account_id=VALUES(github_account_id),github_login=VALUES(github_login),credential=VALUES(credential)`,
          [owner, randomUUID(), config.clientId, person.id, person.login, seal(credential)]);
        await q('INSERT INTO audit_events(user_id,action) VALUES(?,?)', [owner, 'github.account_connected']);
      });
    } finally {
      await query('DELETE FROM github_member_states WHERE state_hash=? AND user_id=? AND claimed=TRUE', [key[0], owner]);
    }
    res.json({ message: 'GitHub account connected.' });
  });

  router.post('/disconnect', async (req, res) => {
    if (!await protect(req, res, 'github-unlink')) return;
    await transaction(async q => {
      await q('SELECT id FROM users WHERE id=? FOR UPDATE', [req.user.id]);
      await q('DELETE FROM github_member_states WHERE user_id=?', [req.user.id]);
      await q('DELETE FROM github_member_links WHERE user_id=?', [req.user.id]);
      await q('INSERT INTO audit_events(user_id,action) VALUES(?,?)', [req.user.id, 'github.account_disconnected']);
    });
    res.json({ message: 'GitHub disconnected from this workspace.' });
  });

  router.post('/release-checks/:id/publish', async (req, res) => {
    const owner = req.user.id;
    await throttle('github-publish:'+owner, 20);
    const config = await setup();
    const result = await withAccess(owner, grant => transaction(async q => {
      const [record] = await q(`SELECT c.id,c.repository_url,c.commit_sha,c.decision,c.digest,m.github_id
        FROM release_checks c JOIN repositories r ON r.user_id=c.user_id AND r.url=c.repository_url
        JOIN repository_metadata m ON m.repository_id=r.id AND m.user_id=c.user_id
        WHERE c.id=? AND c.user_id=? FOR UPDATE`, [req.params.id, owner]);
      if (!record) throw problem('Save the repository in this workspace and choose one of its release checks.', 404);
      const [active] = await q('SELECT link_id FROM github_member_links WHERE user_id=? AND link_id=? AND client_id=? FOR UPDATE',
        [owner, grant.id, config.clientId]);
      if (!active) throw problem('The GitHub connection changed. Reconnect and try again.', 409);
      const [published] = await q('SELECT check_run_id FROM github_release_publications WHERE release_id=?',[record.id]);
      const checkId = published?.check_run_id || await publishEvidence(provider.checkRequest, grant.access, config.slug, record);
      if (!published) {
        await q('INSERT INTO github_release_publications(release_id,check_run_id) VALUES(?,?)',[record.id,checkId]);
        await q('INSERT INTO audit_events(user_id,action) VALUES(?,?)',[owner,'github.release_check_published']);
      }
      return { url:'https://github.com/'+repositoryName(record.repository_url)+'/runs/'+githubId(checkId) };
    }));
    res.json(result);
  });

  router.get('/installations', async (req, res) => {
    const page = pageNumber(req.query.page);
    await throttle('github-list:' + req.user.id, 100);
    res.json(await withAccess(req.user.id, grant => provider.installations(grant.access, page)));
  });

  router.get('/installations/:id/repositories', async (req, res) => {
    const page = pageNumber(req.query.page), id = githubId(req.params.id);
    await throttle('github-list:' + req.user.id, 100);
    res.json(await withAccess(req.user.id, grant => provider.choices(grant.access, id, page)));
  });

  async function checkAndSave(req, reference) {
    const owner = req.user.id;
    const url = 'https://github.com/' + repositoryName(reference?.url || req.body.url);
    const access = req.body.access || 'public';
    if (!['public','member'].includes(access)) throw problem('Select public or authorized GitHub access.');
    await throttle('github-repository:' + owner, 40);
    const save = async grant => {
      const data = await provider.repository(url, grant?.access);
      if (!grant && data.visibility !== 'public') throw problem('Authorize GitHub to add a private repository.', 403);
      const id = await rememberRepository(owner, url, data, { referenceId: reference?.id, grantId: grant?.id });
      return { id, message: 'Repository details updated from GitHub.' };
    };
    return access === 'member' ? withAccess(owner, save) : save(null);
  }

  router.post('/repositories', async (req, res) => res.json(await checkAndSave(req, null)));
  router.post('/repositories/:id/refresh', async (req, res) => {
    const [reference] = await query('SELECT id,url FROM repositories WHERE id=? AND user_id=?', [req.params.id, req.user.id]);
    if (!reference) throw problem('That repository is not in your workspace.', 404);
    res.json(await checkAndSave(req, reference));
  });
  return router;
}
