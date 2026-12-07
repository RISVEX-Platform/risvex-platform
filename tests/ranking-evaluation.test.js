import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {evaluateRanking} from '../scripts/evaluate-ranking.js';
const fixture=JSON.parse(readFileSync(new URL('../evaluation/ranking-fixture.json',import.meta.url)));
test('known top-one ranking wins, losses and undefined denominators',()=>{
  const r=evaluateRanking(fixture,1);
  assert.deepEqual(r.prs[0].risk.top,['B']);
  assert.equal(r.prs[0].risk.ndcg,1);
  assert.equal(r.prs[0].severity.ndcg,1/7);
  assert.equal(r.prs[1].risk.ndcg,0);
  assert.equal(r.prs[1].severity.ndcg,1);
  assert.equal(r.prs[2].risk.recall,null);
  assert.deepEqual(r.summary.risk.ndcg,{mean:.5,eligiblePRs:2});
});
test('uses log discount at second rank, rejects duplicate observations and invalid cutoffs',()=>{
  const r=evaluateRanking(fixture,2);
  const discount=1/Math.log2(3);
  assert.ok(Math.abs(r.prs[0].severity.ndcg-(1+7*discount)/(7+discount))<1e-10);
  assert.throws(()=>evaluateRanking(fixture,0));
  const repeated=structuredClone(fixture);
  repeated.prs[0].findings.push(repeated.prs[0].findings[0]);
  assert.throws(()=>evaluateRanking(repeated));
});
