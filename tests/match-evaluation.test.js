import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {evaluate} from '../scripts/evaluate-matches.js';

const fixture = JSON.parse(readFileSync(new URL('../evaluation/dependency-pairs.json',import.meta.url)));
test('reports the exact misses and baseline false positives from raw scanner fixtures',()=>{
  const report = evaluate(fixture);
  assert.equal(report.pairCount,12);
  assert.equal(report.dependencyMatcher.trueNegative,6);
  assert.equal(report.dependencyMatcher.truePositive,6);
  assert.equal(report.dependencyMatcher.falsePositive,0);
  assert.deepEqual(report.dependencyMatcher.errors.map(e=>e.id),[]);
  assert.equal(report.dependencyMatcher.f1,1);
  assert.equal(report.advisoryOnly.falsePositive,5);
});
test('undefined rates remain null and invalid or repeated labels cannot alter totals',()=>{
  const negative = fixture.pairs.find(p=>p.id==='other-advisory');
  const single = evaluate({...fixture,pairs:[negative]});
  assert.equal(single.dependencyMatcher.precision,null);
  assert.equal(single.dependencyMatcher.recall,null);
  for (const invalid of [
    {...negative,id:'repeated',left:negative.right,right:negative.left},
    {...negative,id:'wrong',same:'false'},
    {...negative,id:'unknown',left:'absent'},
    {...negative,id:'same-source',left:negative.right},
    {...negative}
  ]) assert.throws(()=>evaluate({...fixture,pairs:[negative,invalid]}));
});
