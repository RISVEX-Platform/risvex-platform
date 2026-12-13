import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,randomBytes} from 'node:crypto';
import {registrationURL, manifest, registrationSettings, registrationRoutes} from '../lib/github-registration.js';
import {evaluateRelease} from '../lib/releases.js';
import {publishEvidence} from '../lib/github-checks.js';

test('organization registration fixes the owner, callback and necessary repository permissions', () => {
  assert.equal(registrationURL,'https://github.com/organizations/RISVEX-Platform/settings/apps/new');
  assert.equal(manifest.hook_attributes.url,'https://risvex.io/api/integrations/github/webhook');
  assert.deepEqual(manifest.default_permissions,{metadata:'read',pull_requests:'read',checks:'write'});
  assert.deepEqual(manifest.callback_urls,['https://risvex.io/github/callback/']);
  const app = {owner:{type:'Organization',id:365874799},id:10,slug:'risvex-fixture',
    client_id:'Iv1.fixture',client_secret:'x'.repeat(24),webhook_secret:'y'.repeat(32),
    pem:generateKeyPairSync('rsa',{modulusLength:2048}).privateKey.export({type:'pkcs8',format:'pem'})};
  const result = registrationSettings(app);
  assert.equal(result.github.appId,'10');
  assert.equal(result.github_members.slug,'risvex-fixture');
  assert.throws(()=>registrationSettings({...app,owner:{type:'User',id:365874799}}));
  assert.throws(()=>registrationSettings({...app,owner:{type:'Organization',id:1}}));
});

const record={id:'test-release',repository_url:'https://github.com/example/team',github_id:'21',
  commit_sha:'a'.repeat(40),digest:'b'.repeat(64),decision:'allow'};
test('check publication limits disclosure and records allow as informational', async () => {
  const writes=[];
  const call=async (path,_access,body)=>{
    if(body){writes.push(body);assert.equal(path,'/repos/example/team/check-runs');return {id:125};}
    if(path.includes('?'))return {total_count:0,check_runs:[]};
    return {id:21,full_name:'example/team',permissions:{push:true}};
  };
  assert.equal(await publishEvidence(call,'fixture','risvex',record),'125');
  assert.equal(writes[0].conclusion,'neutral');
  assert.equal(writes[0].head_sha,record.commit_sha);
  assert.deepEqual(Object.keys(writes[0].output).sort(),['summary','title']);
  assert.ok(writes[0].output.summary.includes(record.digest));
});

test('every release policy decision has a GitHub conclusion', async () => {
  const policy = {requiredScanners:['semgrep'], blockAt:'Critical', flagAt:'High', missingEvidence:'flag'};
  const cleanReport = [{scanner:'semgrep', scanner_errors:0, ignored_count:0, outcome:"empty", finding_count:0}];
  for (const [findings, reports, expected] of [
    [[], cleanReport, 'neutral'],
    [[], [], 'action_required'],
    [[{severity:'High'}], cleanReport, 'action_required'],
    [[{severity:'Critical'}], cleanReport, 'failure']
  ]) {
    const {decision} = evaluateRelease(policy, findings, reports);
    const writes = [];
    const request = async (path, _access, body) => {
      if (body) { writes.push(body); return {id:12}; }
      if (path.includes('?')) return {total_count:0, check_runs:[]};
      return {id:21, full_name:'example/team', permissions:{push:true}};
    };
    await publishEvidence(request, 'fixture', 'risvex', {...record, decision});
    assert.deepEqual(writes.map(check => check.conclusion), [expected]);
  }
});

test('incomplete check history prevents a duplicate publication', async () => {
  const repo = {id:21, full_name:'example/team', permissions:{push:true}};
  for (const history of [null, {}, {check_runs:[]}, {total_count:1,check_runs:[]}, {total_count:101,check_runs:[]}]) {
    const request = async (path, _access, body) => {
      assert.equal(body, undefined);
      return path.includes('?') ? history : repo;
    };
    await assert.rejects(publishEvidence(request, 'fixture', 'risvex', record), {status:502});
  }
  const pages = [];
  const request = async (path, _access, body) => {
    assert.equal(body, undefined);
    if (!path.includes('?')) return repo;
    const page = new URL(path,'https://api.github.com').searchParams.get('page');
    pages.push(page);
    return {total_count:101, check_runs: page === '1' ? Array(100).fill({}) : [
      {app:{slug:'risvex'}, id:23, head_sha:record.commit_sha, external_id:'risvex:'+record.id+':'+record.digest}
    ]};
  };
  assert.equal(await publishEvidence(request, 'fixture', 'risvex', record),'23');
  assert.deepEqual(pages, ['1','2']);
});

test('publication requires a matching writable repository and recovers an existing check', async () => {
  for (const denied of [{id:22,permissions:{push:true}},{id:21,permissions:{push:false}},{id:21,archived:true,permissions:{push:true}}]) {
    await assert.rejects(publishEvidence(async()=>({full_name:'example/team',...denied}),'fixture','risvex',record));
  }
  let writes=0;
  const get=async (path,_token,body)=>{
    if(body)writes++;
    if(path.includes('?'))return {total_count:1,check_runs:[{id:42,app:{slug:'risvex'},head_sha:record.commit_sha,
      external_id:'risvex:'+record.id+':'+record.digest}]};
    return {id:21,full_name:'example/team',permissions:{push:true}};
  };
  assert.equal(await publishEvidence(get,'fixture','risvex',record),'42');assert.equal(writes,0);
});


test('registration callback is bound to the unlocked administrator session and returns only an install link', async () => {
  const {default:express}=await import('express');
  const {default:inject}=await import('light-my-request');
  const {unseal}=await import('../lib/settings.js');
  const originalKey=process.env.SETTINGS_ENCRYPTION_KEY;
  process.env.SETTINGS_ENCRYPTION_KEY=randomBytes(32).toString('hex');
  let pending, saved, unlocked=false, session='session-A', admin='owner-A', exchanges=0;
  const read=async (sql,args)=>{
    if(sql.startsWith('SELECT name'))return saved?[{name:'github'}]:[];
    if(sql.startsWith('INSERT INTO github_registration_states')){pending=args;return {};}
    if(sql.startsWith('DELETE FROM github_registration_states')){
      const ok=pending&&pending.every((x,i)=>x===args[i]);if(ok)pending=null;
      return {affectedRows:ok?1:0};
    }
    if(sql.startsWith('SELECT s.id'))return [{id:session}];
    if(sql.startsWith('INSERT INTO system_settings')){saved=args;return {};}
    if(sql.startsWith('INSERT INTO audit_events'))return {};
    assert.fail('Unexpected registration query');
  };
  const app=express();app.use(express.json());
  app.use((req,res,next)=>{req.adminId=admin;req.session={id:session};next();});
  const elevated=async()=>{if(!unlocked)throw Object.assign(Error('Locked'),{status:403});};
  const exchange=async()=>{
    exchanges++;
    return {owner:{type:'Organization',id:365874799},id:10,slug:'risvex-fixture',client_id:'Iv1.fixture',
      client_secret:'x'.repeat(24),webhook_secret:'y'.repeat(32),
      pem:generateKeyPairSync('rsa',{modulusLength:2048}).privateKey.export({type:'pkcs8',format:'pem'})};
  };
  registrationRoutes(app,elevated,async()=>{},{read,transact:f=>f(read),refresh:async()=>{},exchange});
  app.use((err,req,res,next)=>res.status(err.status||500).json({error:err.message}));
  const post=(action,data={})=>inject(app,{method:'POST',url:'/api/admin/github/registration/'+action,
    headers:{'Content-Type':'application/json'},payload:JSON.stringify(data)});
  try{
    assert.equal((await post('start')).statusCode,403);
    unlocked=true;
    const start=(await post('start')).json(), state=new URL(start.action).searchParams.get('state');
    const attempt={state,code:'fixture-code'};
    session='session-B';assert.equal((await post('complete',attempt)).statusCode,409);
    session='session-A';admin='owner-B';assert.equal((await post('complete',attempt)).statusCode,409);
    assert.equal(exchanges,0);admin='owner-A';
    const completed=await post('complete',attempt);
    assert.equal(completed.statusCode,200);
    assert.deepEqual(completed.json(),{installURL:'https://github.com/apps/risvex-fixture/installations/new'});
    assert.ok(!saved[0].includes('PRIVATE KEY'));assert.equal(unseal(saved[0]).appId,'10');
    assert.equal(unseal(saved[2]).clientId,'Iv1.fixture');
    assert.equal((await post('complete',attempt)).statusCode,409);
    assert.equal((await post('start')).statusCode,409);assert.equal(exchanges,1);
  }finally{
    if(originalKey===undefined)delete process.env.SETTINGS_ENCRYPTION_KEY;else process.env.SETTINGS_ENCRYPTION_KEY=originalKey;
  }
});
