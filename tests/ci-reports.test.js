import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash, randomInt, randomUUID} from 'node:crypto';
import {generateKeyPair, SignJWT} from 'jose';
import express from 'express';
import inject from 'light-my-request';
import {ciReportReceiver, recentRevisions} from '../lib/ci-reports.js';
import {summarize} from '../scripts/ci-scan.js';
import {query, migrate, pool} from '../lib/database.js';

const {privateKey,publicKey} = await generateKeyPair('RS256');
const repository = 'RISVEX-Platform/risvex-platform';
const ref = 'refs/heads/development';
const sha = 'a'.repeat(40);
const installationId = String(randomInt(2000000000,4000000000));
const claims = {
  iss:'https://token.actions.githubusercontent.com', sub:'repo:'+repository+':ref:'+ref,
  repository, repository_id:'1486624344', repository_owner_id:'365874799',
  repository_visibility:'private', runner_environment:'github-hosted', event_name:'push',
  ref, workflow_ref:repository+'/.github/workflows/ci.yml@'+ref, workflow_sha:sha, sha,
  run_id:'98765', run_number:'15', run_attempt:'1'
};
const severity = {info:0,low:0,moderate:2,high:0,critical:0,total:2};
const clean = summarize('gitleaks','8.30.1',0,Buffer.from('[]'));
const npm = summarize('npm','10.9.0',1,Buffer.from(JSON.stringify({metadata:{vulnerabilities:severity}})));
const summary = {gitleaks:clean,npm};

async function sign(body, overrides={}) {
  const now = Math.floor(Date.now()/1000);
  const aud = 'https://risvex.io/ci/'+createHash('sha256').update(body).digest('hex');
  return new SignJWT({...claims,iat:now,exp:now+300,nbf:now-5,aud,...overrides})
    .setProtectedHeader({alg:'RS256'}).sign(privateKey);
}

function receiver(execute) {
  const app = express();
  app.post('/ci',express.raw({type:'application/json',limit:'8kb'}),ciReportReceiver({
    keys:publicKey,execute,config:() => ({installationId})
  }));
  app.use((error,_req,res,_next)=>res.status(error.status||500).json({error:error.message}));
  return async (report=summary, overrides={}, token) => {
    const payload = JSON.stringify(report);
    const jwt = token ?? await sign(payload,overrides);
    return inject(app,{method:'POST',url:'/ci',payload,headers:{
      'content-type':'application/json',authorization:'Bearer '+jwt
    }});
  };
}

test('scanner summaries exclude raw findings and distinguish scanner errors from clean results', () => {
  const raw = Buffer.from('[{"Secret":"sensitive fixture","File":"private.txt"}]');
  const report = summarize('gitleaks','8.30.1',10,raw);
  assert.deepEqual(Object.keys(report).sort(),['digest','status','total','version']);
  assert.equal(report.status,'findings');
  assert.equal(report.total,1);
  assert.equal(clean.status,'clean');
  assert.equal(npm.severity.moderate,2);
  assert.throws(()=>summarize('gitleaks','8.30.1',1,Buffer.from('[]')));
  assert.throws(()=>summarize('npm','10.9.0',1,Buffer.from('{"error":{}}')));
  assert.throws(()=>summarize('npm','10.9.0',0,Buffer.from(JSON.stringify({metadata:{vulnerabilities:severity}}))));
});

test('the workflow identity is bound to the approved repository, branch, commit and exact bytes',async()=>{
  const send=receiver(()=>assert.fail('Rejected request reached storage'));
  const signed=await sign(JSON.stringify(summary));
  assert.equal((await send({...summary,npm:null},{},signed)).statusCode,401);
  assert.equal((await send(summary,{},'invalid')).statusCode,401);
  assert.equal((await send(summary,{exp:1})).statusCode,401);
  assert.equal((await send(summary,{iss:'https://example.invalid'})).statusCode,401);
  for (const invalid of [{repository_id:'1'},{repository_owner_id:'1'},{ref:'refs/heads/main'},
    {workflow_ref:'different'},{job_workflow_ref:'another/repo'},{event_name:'pull_request'},
    {sha:'b'.repeat(40)},{runner_environment:'self-hosted'},{run_id:'invalid'},{repository_visibility:'public'}])
    assert.equal((await send(summary,invalid)).statusCode,403);
  for (const raw of [{...summary,account:'a'}, {...summary,gitleaks:{...clean,Secret:'discard'}},
    {...summary,npm:{...npm,total:5}}, {...summary,gitleaks:{status:'error',raw:'input'}},
    {gitleaks:null,npm:null}])
    assert.equal((await send(raw)).statusCode,422);
});

test('an authenticated run without a webhook keeps its evidence pending', async()=>{
  const calls=[];
  const send=receiver(async(sql,args)=>{calls.push({sql,args});return [];});
  const result=await send({gitleaks:{status:'error'},npm:null},{
    sub:'repo:RISVEX-Platform@365874799/risvex-platform@1486624344:ref:'+ref
  });
  assert.equal(result.statusCode,200);
  assert.deepEqual(result.json(),{accepted:true,commit:sha,runId:'98765',matchedRevision:false});
  assert.deepEqual(calls[0].args.slice(0,6),[installationId,claims.repository_id,'98765','1','15',sha]);
  assert.deepEqual(JSON.parse(calls[0].args.at(-1)),{gitleaks:{status:'error'},npm:null});
});

test('MySQL keeps retries immutable and matches CI only to the same installation, repository and head',
  {skip:!process.env.DB_NAME || !process.env.DB_USER},async()=>{
    await migrate();
    const ids=Array.from({length:4},()=>randomUUID());
    const base=createHash('sha1').update(ids[0]).digest('hex');
    const send=receiver(query);
    const entries=async()=> (await recentRevisions()).filter(r=>r.repository===repository+'-'+ids[0]);
    try {
      const replies=await Promise.all([send(),send()]);
      for(const result of replies) {
        assert.equal(result.statusCode,200);
        assert.equal(result.json().matchedRevision,false);
      }
      assert.equal((await send({...summary,npm:null})).statusCode,409);
      const comparisons=[
        [installationId,claims.repository_id,sha],[installationId,claims.repository_id,'b'.repeat(40)],
        [installationId,'1',sha],['1',claims.repository_id,sha]
      ];
      for (const [i,[install,repo,head]] of comparisons.entries()) {
        await query('INSERT INTO github_events(id,event,action,repository,installation_id) VALUES(?,?,?,?,?)',
          [ids[i],'pull_request','opened',repository+'-'+ids[0],install]);
        await query('INSERT INTO github_pr_revisions(installation_id,repository_id,pr_number,base_sha,head_sha,delivery_id) VALUES(?,?,?,?,?,?)',
          [install,repo,i+1,base,head,ids[i]]);
      }
      const first=await entries();
      assert.equal(first.length,4);
      assert.equal(first.filter(r=>r.ci).length,1);
      assert.equal(first.find(r=>r.pr_number===1).ci.npm.total,2);
      assert.equal((await send({gitleaks:{status:'error'},npm:null},{run_attempt:'3'})).json().matchedRevision,true);
      assert.equal((await send(summary,{run_attempt:'2'})).statusCode,200);
      const latest=(await entries()).find(r=>r.pr_number===1).ci;
      assert.equal(latest.attempt,3);
      assert.equal(latest.gitleaks.status,'error');
      assert.equal(latest.npm,null);
      const [rows]=await query('SELECT COUNT(*) n FROM github_ci_reports WHERE installation_id=? AND run_id=?',[installationId,claims.run_id]);
      assert.equal(rows.n,3);
    } finally {
      await query('DELETE FROM github_ci_reports WHERE installation_id=? AND run_id=?',[installationId,claims.run_id]);
      await query('DELETE FROM github_events WHERE id IN (?,?,?,?)',ids);
      await pool.end();
    }
});
