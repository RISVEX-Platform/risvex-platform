import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';

const script = readFileSync(new URL('../public/assets/github-callback.js', import.meta.url), 'utf8');
async function callback(search, completeResponse = new Response(null,{status:204})) {
  const result = {}, requests = [], redirects = [], cleaned = [];
  await runInNewContext(script, {
    document:{querySelector:() => result},
    history:{replaceState:(_value,_title,path) => cleaned.push(path)},
    location:{pathname:'/github/callback/', search, replace:url => redirects.push(url)},
    URLSearchParams, AbortSignal,
    fetch: async (path, options) => {
      requests.push({path, options});
      return path === '/api/bootstrap' ? Response.json({csrf:'fixture'}) : completeResponse;
    }
  });
  assert.deepEqual(cleaned, ['/github/callback/']);
  return {requests, redirects, message:result.textContent};
}

test('denied GitHub callbacks cancel only the pending request', async () => {
  const {requests, redirects, message} = await callback('?error=access_denied&state=abc&code=unused');
  assert.deepEqual(requests.map(r => r.path), ['/api/bootstrap','/api/account/github/cancel']);
  assert.deepEqual(JSON.parse(requests[1].options.body), {state:'abc'});
  assert.equal(requests[1].options.headers['X-CSRF-Token'],'fixture');
  assert.deepEqual(redirects, []);
  assert.match(message,/canceled/i);
});

test('incomplete callbacks report their outcome without exchanging credentials', async () => {
  for (const [query, message] of [
    ['?error=access_denied',/canceled/i], ['?error=server_error&state=abc&code=unused',/new connection/i],
    ['?state=abc',/new connection/i]
  ]) {
    const result = await callback(query);
    assert.deepEqual(result.requests, []);
    assert.match(result.message, message);
  }
});

test('the workspace opens only on successful callback completion', async () => {
  const success = await callback('?state=abc&code=accepted', Response.json({connected:true}));
  assert.deepEqual(success.requests.map(r => r.path), ['/api/bootstrap','/api/account/github/complete']);
  assert.deepEqual(JSON.parse(success.requests[1].options.body), {state:'abc',code:'accepted'});
  assert.deepEqual(success.redirects, ['https://app.risvex.io/repositories/']);
  const failed = await callback('?state=abc&code=expired', Response.json({error:'This request expired.'},{status:409}));
  assert.deepEqual(failed.redirects, []);
  assert.equal(failed.message,'This request expired.');
});
