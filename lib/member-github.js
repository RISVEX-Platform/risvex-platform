import { createHash, randomBytes } from 'node:crypto';
import { query } from './database.js';
import { unseal } from './settings.js';

export const callbackURL = 'https://risvex.io/github/callback/';
const apiOrigin = 'https://api.github.com';
const tokenURL = 'https://github.com/login/oauth/access_token';
export const problem = (message, status = 400) => Object.assign(new Error(message), { status });

export async function memberConfig() {
  const [row] = await query("SELECT value FROM system_settings WHERE name='github_members'");
  return row ? unseal(row.value) : null;
}

export function validateMemberConfig(input, prior = {}) {
  const slug = String(input.slug || '').trim();
  const clientId = String(input.clientId || '').trim();
  const clientSecret = input.clientSecret || (clientId === prior.clientId && prior.clientSecret);
  if (!/^[a-z\d](?:[a-z\d-]{0,98}[a-z\d])?$/i.test(slug))
    throw problem('Enter the GitHub App slug that follows github.com/apps/.');
  if (!/^[A-Za-z0-9._-]{8,100}$/.test(clientId))
    throw problem('Enter the client ID from the GitHub App settings.');
  if (typeof clientSecret !== 'string' || !/^[\x21-\x7e]{16,255}$/.test(clientSecret))
    throw problem('Enter the client secret for this GitHub App.');
  return { slug: slug.toLowerCase(), clientId, clientSecret };
}

export function authorizationRequest(clientId, state) {
  const verifier = randomBytes(48).toString('base64url');
  const challenge = createHash('sha256').update(verifier).digest('base64url');
  const url = new URL('https://github.com/login/oauth/authorize');
  url.search = new URLSearchParams({ client_id: clientId, redirect_uri: callbackURL, state,
    code_challenge: challenge, code_challenge_method: 'S256' });
  return { url: url.href, verifier };
}

export function repositoryName(url) {
  const match = typeof url === 'string' && /^https:\/\/github\.com\/([a-z\d][a-z\d_-]{0,38})\/([a-z\d_.-]{1,104})\/?$/i.exec(url.trim());
  const name = match && match[2].replace(/\.git$/i, '');
  if (!match || !name || name === '.' || name === '..' || name.length > 100)
    throw problem('Enter a GitHub repository URL such as https://github.com/team/project.');
  return match[1] + '/' + name;
}

export function githubId(value) {
  if ((typeof value !== 'string' && !Number.isSafeInteger(value)) || !/^[1-9]\d{0,19}$/.test(String(value)))
    throw problem('The GitHub identifier is invalid.');
  return String(value);
}

function metadata(row) {
  const name = repositoryName('https://github.com/' + row.full_name);
  if (name !== row.full_name || typeof row.private !== 'boolean' || typeof row.archived !== 'boolean' ||
      typeof row.default_branch !== 'string' || row.default_branch.length > 255)
    throw problem('GitHub returned incomplete repository details. Try again.', 503);
  const visibility = row.visibility === 'internal' ? 'internal' : row.private ? 'private' : 'public';
  return { id: githubId(row.id), name, url: 'https://github.com/' + name, visibility,
    branch: row.default_branch, archived: row.archived };
}

async function request(url, options) {
  try { return await fetch(url, { ...options, redirect: 'manual', signal: AbortSignal.timeout(9000) }); }
  catch { throw problem('GitHub could not be reached. Please try again.', 503); }
}

function upstreamError(response) {
  if (response.status === 401) return Object.assign(problem('GitHub authorization expired or was revoked. Reconnect GitHub to continue.', 409), { revoked: true });
  if (response.status === 404) return problem('GitHub could not find this repository or installation with the selected access.', 404);
  if (response.status === 429 || (response.status === 403 && (response.headers.get('x-ratelimit-remaining') === '0' || response.headers.has('retry-after'))))
    return problem('GitHub has temporarily limited requests. Please try again later.', 503);
  if (response.status === 403) return problem('GitHub declined access. Check the installation and your repository permissions.', 403);
  return problem('GitHub could not complete the request. Please try again.', 503);
}

async function api(path, accessToken, allowMove = false, body) {
  const headers = { Accept: 'application/vnd.github+json', 'User-Agent': 'RISVEX',
    'X-GitHub-Api-Version': '2022-11-28' };
  if (accessToken) headers.Authorization = 'Bearer ' + accessToken;
  const options = { headers };
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
    options.method = 'POST';
    options.body = JSON.stringify(body);
  }
  let response = await request(apiOrigin + path, options);
  if (allowMove && [301, 302, 307, 308].includes(response.status)) {
    const moved = new URL(response.headers.get('location') || '/', apiOrigin);
    if (moved.origin !== apiOrigin || moved.username || moved.password || moved.search || moved.hash ||
        !/^\/repositories\/[1-9]\d*$/.test(moved.pathname))
      throw problem('This repository moved. Enter its current GitHub URL.', 409);
    response = await request(moved.href, { headers });
  }
  if (!response.ok) throw upstreamError(response);
  return response.json();
}

async function tokenRequest(config, grant) {
  const response = await request(tokenURL, { method: 'POST', headers: { Accept: 'application/json',
    'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({
      client_id: config.clientId, client_secret: config.clientSecret, ...grant }) });
  if (!response.ok) throw problem('GitHub could not authorize this connection. Check the GitHub App settings and try again.', 503);
  const value = await response.json();
  if (value.error || typeof value.access_token !== 'string' || !value.access_token ||
      value.token_type?.toLowerCase() !== 'bearer')
    throw problem('GitHub authorization could not be completed. Reconnect from Repositories.', 409);
  const end = seconds => Number.isSafeInteger(seconds) && seconds > 0 ? Date.now() + seconds * 1000 : null;
  return { access: value.access_token, refresh: value.refresh_token || null, expires: end(value.expires_in),
    refreshExpires: end(value.refresh_token_expires_in) };
}

export const github = {
  exchange: (config, code, verifier) => tokenRequest(config, { code, code_verifier: verifier, redirect_uri: callbackURL }),
  refresh: (config, refreshToken) => tokenRequest(config, { grant_type: 'refresh_token', refresh_token: refreshToken }),
  async checkRequest(path, access, body) {
    return api(path, access, false, body);
  },
  async identity(access) {
    const person = await api('/user', access);
    if (typeof person.login !== 'string' || !person.login || person.login.length > 100)
      throw problem('GitHub did not return an account name. Try again.', 503);
    return { id: githubId(person.id), login: person.login };
  },
  async repository(url, access) {
    const name = repositoryName(url);
    const row = metadata(await api('/repos/' + name, access, true));
    if (!access && row.visibility !== 'public') throw problem('Authorize GitHub to add a private repository.', 403);
    return row;
  },
  async installations(access, page) {
    const result = await api('/user/installations?per_page=30&page=' + page, access);
    return { items: result.installations.filter(x => !x.suspended_at).map(x => ({
      id: githubId(x.id), name: String(x.account.login).slice(0,100) })), more: page * 30 < result.total_count };
  },
  async choices(access, id, page) {
    const result = await api('/user/installations/' + githubId(id) + '/repositories?per_page=30&page=' + page, access);
    return { items: result.repositories.map(metadata), more: page * 30 < result.total_count };
  }
};
