import { token, digest } from './security.js';
import { transaction, query } from './database.js';
import { seal, loadSettings } from './settings.js';
import { validateGitHub } from './github.js';
import { validateMemberConfig, callbackURL, problem } from './member-github.js';

const org = 'RISVEX-Platform';
const ownerId = '365874799';
export const registrationURL = 'https://github.com/organizations/' + org + '/settings/apps/new';
export const manifest = {
  name: 'RISVEX Release Reviews',
  url: 'https://risvex.io',
  description: 'Connect selected repositories and publish release evidence for a reviewed commit.',
  public: true,
  hook_attributes: { url: 'https://risvex.io/api/integrations/github/webhook', active: true },
  redirect_url: 'https://risvex.io/github/setup/',
  callback_urls: [callbackURL],
  setup_url: 'https://app.risvex.io/repositories/',
  request_oauth_on_install: false,
  default_events: ['pull_request'],
  default_permissions: { metadata: 'read', pull_requests: 'read', checks: 'write' }
};

export function registrationSettings(app) {
  if (app?.owner?.type !== 'Organization' || String(app.owner.id) !== ownerId)
    throw problem('The app must belong to the RISVEX-Platform organization.', 403);
  const settings = validateGitHub({
    appId: String(app.id), privateKey: app.pem, webhookSecret: app.webhook_secret
  });
  const member = validateMemberConfig({
    slug: app.slug, clientId: app.client_id, clientSecret: app.client_secret
  });
  return { github: settings, github_members: member };
}

async function convert(code) {
  const response = await fetch('https://api.github.com/app-manifests/' + encodeURIComponent(code) + '/conversions', {
    method: 'POST', redirect: 'error', signal: AbortSignal.timeout(9000),
    headers: { Accept: 'application/vnd.github+json', 'User-Agent': 'RISVEX', 'X-GitHub-Api-Version': '2022-11-28' }
  });
  if (!response.ok) throw problem('GitHub could not finish registration. Check your organization’s existing apps before starting again.', 409);
  return response.json();
}

export function registrationRoutes(app, elevated, throttle, {
  exchange = convert, read = query, transact = transaction, refresh = loadSettings
} = {}) {
  const existing = "SELECT name FROM system_settings WHERE name IN ('github','github_members') LIMIT 1";
  app.post('/api/admin/github/registration/start', async (req, res) => {
    await elevated(req);
    await throttle('github-registration:'+req.adminId, 6);
    if ((await read(existing)).length) throw problem('GitHub settings already exist. Manage the current app from Administration.', 409);
    const state = token();
    await read(`INSERT INTO github_registration_states(session_id,admin_id,state_hash,expires_at)
      VALUES (?,?,?,DATE_ADD(UTC_TIMESTAMP(),INTERVAL 10 MINUTE))
      ON DUPLICATE KEY UPDATE admin_id=VALUES(admin_id),state_hash=VALUES(state_hash),expires_at=VALUES(expires_at)`,
      [req.session.id, req.adminId, digest(state)]);
    res.json({ action: registrationURL+'?state='+state, manifest });
  });
  app.post('/api/admin/github/registration/complete', async (req, res) => {
    await elevated(req);
    const { code, state } = req.body;
    if (typeof code !== 'string' || !/^[a-z\d_-]{1,256}$/i.test(code) ||
        typeof state !== 'string' || !/^[a-f0-9]{64}$/.test(state))
      throw problem('Invalid GitHub registration callback.');
    const slug = await transact(async q => {
      const claimed = await q(`DELETE FROM github_registration_states
        WHERE session_id=? AND admin_id=? AND state_hash=? AND expires_at>UTC_TIMESTAMP()`,
        [req.session.id, req.adminId, digest(state)]);
      if (!claimed.affectedRows) throw problem('This registration expired or was already completed. Open Administration to check its status.', 409);
      if ((await q(existing)).length) throw problem('GitHub is already configured.', 409);
      const settings = registrationSettings(await exchange(code));
      const [admin] = await q(`SELECT s.id FROM sessions s JOIN admin_members a ON a.user_id=s.user_id
        JOIN admin_reauth e ON e.session_id=s.id
        WHERE s.id=? AND s.user_id=? AND s.expires_at>UTC_TIMESTAMP()
        AND e.expires_at>UTC_TIMESTAMP() FOR UPDATE`, [req.session.id,req.adminId]);
      if (!admin) throw problem('Administrator verification expired. Check the existing app in GitHub settings.', 403);
      // Both records are inserted together. A concurrent or existing setup cannot be overwritten.
      await q(`INSERT INTO system_settings(name,value,updated_by) VALUES ('github',?,?),('github_members',?,?)`,
        [seal(settings.github), req.adminId, seal(settings.github_members), req.adminId]);
      await q('INSERT INTO audit_events(user_id,action) VALUES(?,?)', [req.adminId,'admin.github_app_registered']);
      return settings.github_members.slug;
    });
    await refresh();
    res.json({ installURL:'https://github.com/apps/'+slug+'/installations/new' });
  });
}
