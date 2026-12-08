import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import express from 'express';
import inject from 'light-my-request';
import { github, githubId, repositoryName, callbackURL, authorizationRequest, validateMemberConfig } from '../lib/member-github.js';
import { workspaceGitHub } from '../lib/workspace-github.js';
import { token } from '../lib/security.js';
import { query, pool, migrate } from '../lib/database.js';
import { unseal } from '../lib/settings.js';

const fakeConfig = { slug:'risvex-fixture', clientId:'Iv1.fixture', clientSecret:'unit-fixture-private-value' };
test('member authorization uses PKCE and the fixed callback, and preserves a secret only for the same client', () => {
  const state = token();
  const { url, verifier } = authorizationRequest(fakeConfig.clientId, state);
  const redirect = new URL(url);
  assert.equal(redirect.origin, 'https://github.com');
  assert.equal(redirect.searchParams.get('state'), state);
  assert.equal(redirect.searchParams.get('redirect_uri'), callbackURL);
  assert.equal(redirect.searchParams.get('code_challenge_method'), 'S256');
  assert.equal(redirect.searchParams.get('code_challenge'), createHash('sha256').update(verifier).digest('base64url'));
  assert.ok(!url.includes(verifier) && !url.includes(fakeConfig.clientSecret));
  assert.deepEqual(validateMemberConfig({ ...fakeConfig, clientSecret:'' }, fakeConfig), fakeConfig);
  assert.throws(() => validateMemberConfig({ ...fakeConfig, clientId:'Iv1.other',clientSecret:'' }, fakeConfig));
});

test('repository URLs and provider redirects stay within GitHub', async t => {
  assert.equal(repositoryName('https://github.com/some-org/.github.git/'), 'some-org/.github');
  for (const bad of ['https://localhost/a/b','https://github.com/a/..','https://github.com/a/%2e%2e','https://github.com/a/b?token=x','https://github.com/a/b/c','https://github.com.evil.invalid/a/b'])
    assert.throws(() => repositoryName(bad));
  assert.throws(() => githubId('1/../../'));
  const issued = [];
  const response = { id: 101, full_name: 'new/name', private: true, visibility:'private', default_branch: 'main', archived:false };
  const mock = t.mock.method(globalThis, 'fetch', async (url, options) => {
    issued.push([String(url), options.headers.Authorization]);
    return issued.length === 1 ? new Response(null, { status:301,headers:{ location:'https://api.github.com/repositories/101' } }) : Response.json(response);
  });
  const repo = await github.repository('https://github.com/old/name','fixture-token');
  assert.equal(repo.url, 'https://github.com/new/name');
  assert.deepEqual(issued.map(x => x[0]), ['https://api.github.com/repos/old/name','https://api.github.com/repositories/101']);
  mock.mock.mockImplementation(async () => new Response(null,{status:302,headers:{location:'https://outside.invalid/'}}));
  await assert.rejects(github.repository('https://github.com/old/name','fixture-token'),{status:409});
  mock.mock.mockImplementation(async () => Response.json(response));
  await assert.rejects(github.repository('https://github.com/old/name'),{status:403});
});

test('member repository access, OAuth replay, isolation, refresh and disconnect are enforced in MySQL', { skip: !process.env.DB_NAME || !process.env.DB_USER }, async () => {
  process.env.NODE_ENV = 'test';
  await migrate();
  const owners = [randomUUID(), randomUUID()];
  const sessions = [token(),token()];
  let currentOwner = 0, sessionOverride, refreshes = 0, exchanges = 0, pendingExchange, config = fakeConfig, nowId = '101';
  const calls = [];
  const privateData = { name:'team/private', url:'https://github.com/team/private', visibility:'private', branch:'main', archived:false };
  const provider = {
    async checkRequest(path, access, body) {
      assert.ok(access);
      if (body) { assert.equal(body.conclusion,'action_required'); calls.push('published'); return {id:7122}; }
      if (path.includes('?')) return {total_count:0,check_runs:[]};
      return {id:101,full_name:'team/private',permissions:{push:true}};
    },
    async exchange(_config, _code, verifier) {
      assert.ok(verifier.length >= 43); exchanges++;
      if (pendingExchange) await pendingExchange;
      return {access:'fixture-member-access',refresh:'fixture-renewal',expires:Date.now()-1,refreshExpires:Date.now()+3600000};
    },
    async identity() {return {id:'22',login:'fixture-member'};},
    async refresh() { refreshes++;return {access:'rotated-fixture',refresh:'rotation-2',expires:Date.now()+7200000,refreshExpires:Date.now()+86400000}; },
    async installations(access, page) {calls.push(access);return {items:[{id:'77',name:'team'}],more:page === 1};},
    async choices(access, id) {calls.push(access);return {items:id==='77'?[{...privateData,id:nowId}]:[],more:false};},
    async repository(_url, access) {calls.push(access);return access ? {...privateData,id:nowId} :
      {id:'999',name:'some/project',url:'https://github.com/some/project',branch:'stable',visibility:'public',archived:false};}
  };
  const app = express();
  app.use(express.json());
  app.use((req,_res,next) => {req.user={id:owners[currentOwner]};req.session={id:sessionOverride ?? sessions[currentOwner]};next();});
  app.use(workspaceGitHub(async()=>{}, {provider,configuration:async()=>config}));
  app.use((e,_req,res,_next)=>res.status(e.status||500).json({error:e.message}));
  async function call(path, method='GET', body) {
    const r = await inject(app,{method,url:path, headers:{'Content-Type':'application/json'},payload:body?JSON.stringify(body):undefined});
    const data = r.statusCode === 204 ? null : r.json();
    assert.ok(!JSON.stringify(data).includes('fixture-member-access') && !JSON.stringify(data).includes('rotated-fixture'));
    return {status:r.statusCode,data};
  }
  const post = (path,body={}) => call(path,'POST',body);
  const start = async () => {
    const r=await post('/start');assert.equal(r.status,200,JSON.stringify(r.data));
    return new URL(r.data.authorizeURL).searchParams.get('state');
  };
  try {
    for (const [i,id] of owners.entries()) {
      await query('INSERT INTO users(id,email,name,password_hash,verified) VALUES(?,?,?,?,TRUE)',[id,id+'@example.invalid','Repository fixture','unusable-fixture-hash']);
      await query('INSERT INTO sessions(id,user_id,csrf,expires_at,last_seen) VALUES(?,?,?,DATE_ADD(UTC_TIMESTAMP(),INTERVAL 5 MINUTE),UTC_TIMESTAMP())',[sessions[i],id,token()]);
    }
    config = null;
    assert.equal((await call('/')).data.available,false);
    assert.equal((await post('/start')).status,409);
    const ref = randomUUID();
    await query('INSERT INTO repositories(id,user_id,url,name) VALUES(?,?,?,?)',[ref,owners[0],'https://github.com/some/project','some/project']);
    assert.equal((await post('/repositories/'+ref+'/refresh',{access:'public'})).data.id,ref);
    assert.equal((await post('/repositories',{url:'https://github.com/some/project'})).data.id,ref);
    assert.equal((await call('/')).data.repositories.length,1);
    assert.equal((await call('/')).data.repositories[0].default_branch,'stable');
    config=fakeConfig;
    const state=await start();
    currentOwner=1;
    assert.equal((await post('/cancel',{state})).status,204);
    assert.equal((await post('/complete',{state,code:'fixture'})).status,409);
    assert.equal((await post('/repositories/'+ref+'/refresh')).status,404);
    assert.equal((await call('/')).data.repositories.length,0);
    currentOwner=0;
    sessionOverride=token();
    assert.equal((await post('/cancel',{state})).status,204);
    sessionOverride=undefined;
    assert.equal((await post('/complete',{state,code:'fixture'})).status,200);
    assert.equal((await post('/complete',{state,code:'fixture'})).status,409);
    const canceled=await start();
    assert.equal((await post('/cancel',{state:'malformed'})).status,400);
    assert.equal((await post('/cancel',{state:canceled})).status,204);
    assert.equal((await post('/cancel',{state:canceled})).status,204);
    assert.equal((await post('/complete',{state:canceled,code:'fixture'})).status,409);
    assert.equal((await call('/')).data.login,'fixture-member');
    assert.equal(exchanges,1);
    const [stored]=await query('SELECT credential FROM github_member_links WHERE user_id=?',[owners[0]]);
    assert.ok(!stored.credential.includes('fixture-member-access'));
    assert.equal(unseal(stored.credential).access,'fixture-member-access');
    const [left,right]=await Promise.all([call('/installations'),call('/installations')]);
    assert.equal(left.status,200);assert.equal(right.status,200);assert.equal(refreshes,1);
    assert.ok(calls.includes('rotated-fixture'));
    assert.equal((await call('/installations/77/repositories')).data.items[0].name,'team/private');
    const checked=await post('/repositories',{url:privateData.url,access:'member'});
    assert.equal(checked.status,200,JSON.stringify(checked.data));
    const id=checked.data.id;
    const evidence = randomUUID(),commit='a'.repeat(40);
    await query('INSERT INTO release_checks(id,user_id,repository_url,commit_sha,decision,snapshot,digest) VALUES(?,?,?,?,?,?,?)',
      [evidence,owners[0],privateData.url,commit,'flag','{}','b'.repeat(64)]);
    const publish = '/release-checks/'+evidence+'/publish';
    currentOwner = 1;
    assert.notEqual((await post(publish)).status,200);
    currentOwner = 0;
    assert.equal((await post(publish)).data.url,'https://github.com/team/private/runs/7122');
    assert.equal((await post(publish)).status,200);
    assert.equal(calls.filter(item=>item==='published').length,1);
    privateData.name='team/renamed';privateData.url='https://github.com/team/renamed';
    assert.equal((await post('/repositories/'+id+'/refresh',{access:'member'})).data.id,id);
    nowId='202';
    assert.equal((await post('/repositories/'+id+'/refresh',{access:'member'})).status,409);
    currentOwner=1;
    assert.equal((await call('/installations')).status,409);
    assert.equal((await post('/repositories/'+id+'/refresh',{access:'member'})).status,404);
    assert.equal((await post('/repositories',{url:privateData.url,access:'member'})).status,409);
    currentOwner=0;
    const expired=await start();
    await query('UPDATE github_member_states SET expires_at=DATE_SUB(UTC_TIMESTAMP(),INTERVAL 1 SECOND) WHERE user_id=?',[owners[0]]);
    assert.equal((await post('/complete',{state:expired,code:'fixture'})).status,409);
    const inFlight=await start();
    let releaseExchange,entered;
    const arrived=new Promise(r=>{entered=r;});
    const slow=new Promise(r=>{releaseExchange=r;});
    pendingExchange={then(resolve,reject){entered();slow.then(resolve,reject);}};
    const finish=post('/complete',{state:inFlight,code:'fixture'});
    await arrived;
    assert.equal((await post('/disconnect')).status,200);
    releaseExchange();assert.equal((await finish).status,409);
    assert.equal((await call('/')).data.login,null);
    assert.equal((await call('/installations')).status,409);
  } finally {
    for(const id of owners) {
      await query('DELETE FROM release_checks WHERE user_id=?',[id]);
      await query('DELETE FROM repositories WHERE user_id=?',[id]);
      await query('DELETE FROM sessions WHERE user_id=?',[id]);
      await query('DELETE FROM audit_events WHERE user_id=?',[id]);
      await query('DELETE FROM users WHERE id=?',[id]);
    }
    await pool.end();
  }
});
