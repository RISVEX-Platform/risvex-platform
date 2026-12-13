import {createHash} from 'node:crypto';
import {createRemoteJWKSet, jwtVerify} from 'jose';
import {query} from './database.js';
import {setting} from './settings.js';

// The first CI pilot is restricted to one private repository and its push workflow.
const repository = 'RISVEX-Platform/risvex-platform';
const repositoryId = '1486624344';
const ownerId = '365874799';
const ref = 'refs/heads/development';
const workflow = repository + '/.github/workflows/ci.yml@' + ref;
const subjects = [
  'repo:' + repository + ':ref:' + ref,
  'repo:RISVEX-Platform@' + ownerId + '/risvex-platform@' + repositoryId + ':ref:' + ref
];
const issuer = 'https://token.actions.githubusercontent.com';
const githubKeys = createRemoteJWKSet(new URL(issuer + '/.well-known/jwks'), {timeoutDuration:5000});
const digest = body => createHash('sha256').update(body).digest('hex');
const invalid = () => Object.assign(Error('Invalid scanner report.'), {status:422});
const count = value => Number.isSafeInteger(value) && value >= 0 && value <= 10000000;

function checkScanner(report, scanner) {
  if (report === null) return;
  if (!report || typeof report !== 'object' || Array.isArray(report)) throw invalid();
  if (report.status === 'error') {
    if (Object.keys(report).length !== 1) throw invalid();
    return;
  }
  if (typeof report.version !== 'string' || !/^\d{1,5}\.\d{1,5}\.\d{1,5}$/.test(report.version) ||
      typeof report.digest !== 'string' || !/^[a-f0-9]{64}$/.test(report.digest) ||
      !count(report.total) || report.status !== (report.total === 0 ? 'clean' : 'findings')) throw invalid();
  if (scanner === 'gitleaks') {
    if (Object.keys(report).length !== 4) throw invalid();
  } else {
    const levels = ['info','low','moderate','high','critical'];
    if (Object.keys(report).length !== 5 || !report.severity || Object.keys(report.severity).length !== levels.length ||
        !levels.every(level => count(report.severity[level])) ||
        levels.reduce((sum,level) => sum + report.severity[level],0) !== report.total) throw invalid();
  }
}

function readSummary(raw) {
  let data;
  try { data = JSON.parse(raw.toString('utf8')); } catch { throw invalid(); }
  if (!data || Object.keys(data).length !== 2 || (!data.gitleaks && !data.npm)) throw invalid();
  checkScanner(data.gitleaks, 'gitleaks');
  checkScanner(data.npm, 'npm');
  return data;
}

async function authenticate(token, hash, keys) {
  const audience = 'https://risvex.io/ci/' + hash;
  const {payload} = await jwtVerify(token, keys, {
    issuer, audience, algorithms:['RS256'], requiredClaims:['exp','iat','nbf','sub'],
    maxTokenAge:'5m', clockTolerance:5
  });
  const numericId = id => typeof id === 'string' && /^[1-9]\d{0,17}$/.test(id);
  if (!subjects.includes(payload.sub) || payload.aud !== audience ||
      payload.repository !== repository || payload.repository_id !== repositoryId ||
      payload.repository_owner_id !== ownerId || payload.repository_visibility !== 'private' ||
      payload.ref !== ref || payload.event_name !== 'push' || payload.runner_environment !== 'github-hosted' ||
      payload.workflow_ref !== workflow || payload.workflow_sha !== payload.sha ||
      (payload.job_workflow_ref && payload.job_workflow_ref !== workflow) ||
      typeof payload.sha !== 'string' || !/^[a-f0-9]{40}$/.test(payload.sha) ||
      !numericId(payload.run_id) || !numericId(payload.run_attempt) || !numericId(payload.run_number)) {
    throw Object.assign(Error('Workflow is outside the CI pilot.'), {status:403});
  }
  return payload;
}

export function ciReportReceiver({keys=githubKeys, execute=query, config=() => setting('github')} = {}) {
  return async (req, res) => {
    const authorization = req.get('authorization') || '';
    if (req.get('origin') || !/^Bearer [\w.-]+$/.test(authorization))
      return res.status(401).json({error:'GitHub Actions identity required.'});
    if (!Buffer.isBuffer(req.body)) return res.status(415).json({error:'Expected JSON.'});
    const hash = digest(req.body);
    let run;
    try {
      run = await authenticate(authorization.slice(7), hash, keys);
    } catch (error) {
      if (error.status === 403) return res.status(403).json({error:error.message});
      if (error.code === 'ERR_JWKS_TIMEOUT' || error instanceof TypeError || error.code === 'ERR_JOSE_GENERIC')
        return res.status(503).json({error:'GitHub identity verification temporarily unavailable.'});
      return res.status(401).json({error:'GitHub identity or report digest rejected.'});
    }
    const installation = config()?.installationId;
    if (!installation) return res.status(503).json({error:'GitHub installation is unavailable.'});
    const report = readSummary(req.body);
    const identity = [installation, repositoryId, run.run_id, run.run_attempt];
    try {
      await execute(`INSERT INTO github_ci_reports
        (installation_id,repository_id,run_id,run_attempt,run_number,head_sha,payload_digest,summary)
        VALUES(?,?,?,?,?,?,?,?)`, [...identity,run.run_number,run.sha,hash,JSON.stringify(report)]);
    } catch (error) {
      if (error.code !== 'ER_DUP_ENTRY') throw error;
      const [prior] = await execute(`SELECT head_sha,payload_digest,run_number FROM github_ci_reports
        WHERE installation_id=? AND repository_id=? AND run_id=? AND run_attempt=?`, identity);
      if (!prior || prior.head_sha !== run.sha || prior.payload_digest !== hash || String(prior.run_number) !== run.run_number)
        return res.status(409).json({error:'This run attempt already has different evidence.'});
    }
    // A push and its signed pull_request event may arrive in either order.
    const [match] = await execute(`SELECT 1 FROM github_pr_revisions
      WHERE installation_id=? AND repository_id=? AND head_sha=? LIMIT 1`, [installation,repositoryId,run.sha]);
    res.json({accepted:true, commit:run.sha, runId:run.run_id, matchedRevision:Boolean(match)});
  };
}

export async function recentRevisions(execute=query) {
  const rows = await execute(`SELECT e.repository,r.pr_number,r.base_sha,r.head_sha,r.received_at,
    CAST(c.run_id AS CHAR) AS run_id, c.run_attempt,c.summary,c.received_at AS reported_at
    FROM github_pr_revisions r JOIN github_events e ON e.id=r.delivery_id
    LEFT JOIN github_ci_reports c ON c.installation_id=r.installation_id AND c.repository_id=r.repository_id
      AND c.head_sha=r.head_sha AND c.id=(
        SELECT latest.id FROM github_ci_reports latest WHERE latest.installation_id=r.installation_id
          AND latest.repository_id=r.repository_id AND latest.head_sha=r.head_sha
        ORDER BY latest.run_number DESC, latest.run_attempt DESC LIMIT 1)
    ORDER BY r.received_at DESC,r.delivery_id DESC LIMIT 50`);
  return rows.map(({run_id,run_attempt,summary,reported_at,...revision}) => ({
    ...revision,
    ci:run_id ? {runUrl:'https://github.com/'+repository+'/actions/runs/'+run_id+'/attempts/'+run_attempt,
      runId:run_id,attempt:run_attempt,reportedAt:reported_at,...JSON.parse(summary)} : null
  }));
}
