import test from 'node:test';
import assert from 'node:assert/strict';
import {createHmac, randomInt, randomUUID} from 'node:crypto';
import express from 'express';
import inject from 'light-my-request';
import {createGitHubWebhook} from '../lib/github.js';
import {migrate, pool, query, transaction} from '../lib/database.js';

const secret = 'local-webhook-fixture'.repeat(2);
const installation = randomInt(1000000000,2000000000);
const repository = {id:42,full_name:'example/project'};
const base = 'a'.repeat(40), head = 'b'.repeat(40);
function revision(headSha=head, baseSha=base) {
  return {action:'synchronize', installation:{id:installation}, repository, number:11,
    pull_request:{number:11, state:'open', title:'private title', body:'private description',
      base:{repo:repository,sha:baseSha}, head:{repo:{id:93},sha:headSha}}};
}
function receiver(transact) {
  const app = express();
  app.post('/hook',express.raw({type:'application/json'}),createGitHubWebhook(
    () => ({installationId:String(installation),webhookSecret:secret}), transact));
  return async (payload, id=randomUUID(), event='pull_request', signature) => {
    const raw = JSON.stringify(payload);
    const r = await inject(app,{method:'POST',url:'/hook',payload:raw,headers:{
      'content-type':'application/json', 'x-github-delivery':id, 'x-github-event':event,
      'x-hub-signature-256':signature ?? 'sha256='+createHmac('sha256',secret).update(raw).digest('hex')
    }});
    return {status:r.statusCode,...r.json()};
  };
}

test('signed webhook stores exact fork revision coordinates and excludes PR content', async () => {
  const writes = [];
  const send = receiver(fn => fn(async (_sql,args) => { writes.push(args); }));
  for (const action of ['opened','reopened','ready_for_review','synchronize']) {
    const id = randomUUID(), payload = {...revision(), action};
    assert.equal((await send(payload,id)).status,202);
    assert.deepEqual(writes.at(-1),[String(installation),'42',11,base,head,id]);
  }
  assert.equal(writes.length,8);
  assert.ok(!JSON.stringify(writes).includes('private'));
  const closed=revision(); closed.action='closed'; closed.pull_request.state='closed';
  assert.equal((await send(closed)).status,202);
  assert.equal((await send({zen:'fixture'},randomUUID(),'ping')).status,202);
  assert.equal(writes.length,10);
});

test('invalid or unauthorized revisions produce no intake records', async () => {
  let writes = 0;
  const send = receiver(fn => fn(async () => { writes++; }));
  for (const change of [
    p => { p.pull_request.head.sha='short'; }, p => { delete p.pull_request; },
    p => { p.pull_request.number=12; }, p => { p.pull_request.base.repo={id:91}; },
    p => { p.repository={...repository,id:Number.MAX_SAFE_INTEGER+1}; }
  ]) {
    const p=revision();change(p);
    assert.equal((await send(p)).status,422);
  }
  assert.equal((await send(revision(),randomUUID(),'pull_request','invalid')).status,401);
  assert.equal((await send({...revision(),installation:{id:1}})).status,403);
  assert.equal(writes,0);
});

test('MySQL atomically deduplicates deliveries and keeps each PR comparison separate',
  {skip:!process.env.DB_NAME || !process.env.DB_USER}, async () => {
    await migrate();
    const ids = Array.from({length:8},() => randomUUID());
    const send = receiver(transaction);
    const count = async table => (await query('SELECT COUNT(*) AS n FROM '+table+' WHERE installation_id=?',[String(installation)]))[0].n;
    try {
      const failed = receiver(fn => transaction(q => fn((sql,args) => {
        if (sql.includes('INSERT INTO github_pr_revisions')) throw Error('failed write');
        return q(sql,args);
      })));
      assert.equal((await failed(revision(),ids[0])).status,503);
      assert.equal(await count('github_events'),0);
      const delivery = await Promise.all([send(revision(),ids[0]),send(revision(),ids[0])]);
      assert.deepEqual(delivery.map(x=>x.status),[202,202]);
      assert.deepEqual(delivery.map(x=>x.duplicate).sort(),[false,true]);
      await Promise.all([1,2].map(async n => assert.equal((await send(revision(),ids[n])).status,202)));
      assert.equal(await count('github_pr_revisions'),1);
      const newHead='c'.repeat(40), newBase='d'.repeat(40);
      assert.equal((await send(revision(newHead),ids[3])).status,202);
      assert.equal((await send(revision(newHead,newBase),ids[4])).status,202);
      assert.equal((await send(revision(),ids[5])).status,202);
      const other=revision();other.number=other.pull_request.number=12;
      assert.equal((await send(other,ids[6])).status,202);
      assert.equal(await count('github_pr_revisions'),4);
      const rows=await query('SELECT pr_number,head_sha,base_sha,delivery_id FROM github_pr_revisions WHERE installation_id=?',[String(installation)]);
      assert.ok(rows.some(r=>r.pr_number===11&&r.head_sha===head&&r.base_sha===base&&r.delivery_id===ids[0]));
      assert.ok(rows.some(r=>r.pr_number===11&&r.head_sha===newHead&&r.base_sha===newBase));
    } finally {
      await query('DELETE FROM github_events WHERE id IN ('+ids.map(()=>'?').join(',')+')',ids);
      await pool.end();
    }
});
