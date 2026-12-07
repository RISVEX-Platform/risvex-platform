import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {preparePacket,applyReview} from '../scripts/ranking-review.js';
import {evaluateRanking} from '../scripts/evaluate-ranking.js';
const source=JSON.parse(readFileSync(new URL('../evaluation/ranking-fixture.json',import.meta.url)));
for(const pr of source.prs)for(const f of pr.findings)f.evidence='Synthetic evidence for '+f.id;
test('packet withholds original grades and scores and joins reordered answers by PR and finding',()=>{
 const packet=preparePacket(source);
 for(const item of packet.items){assert.deepEqual(Object.keys(item).sort(),['evidence','grade','key','pr','rationale']);assert.equal(item.grade,null);item.grade=item.evidence.endsWith('A')?3:0;item.rationale='Independent assessment';}
 packet.items.reverse();
 const reviewed=applyReview(source,packet);assert.equal(reviewed.kind,'fixture');
 for(const pr of reviewed.prs)for(const f of pr.findings)assert.equal(f.grade,f.id==='A'?3:0);
 assert.equal(evaluateRanking(reviewed).prs.length,source.prs.length);
});
test('incomplete, duplicated, altered or stale submissions cannot be scored',()=>{
 const packet=preparePacket(source);assert.throws(()=>applyReview(source,packet));
 for(const row of packet.items){row.grade=1;row.rationale='Follow up';}
 for(const mutate of [p=>p.items.pop(),p=>p.items.push(p.items[0]),p=>p.items[0].grade=4,p=>p.items[0].rationale=' ',p=>p.items[0].evidence='changed',p=>p.dataset='wrong']){
  const p=structuredClone(packet);mutate(p);assert.throws(()=>applyReview(source,p));
 }
});

import {compareReviews,finalizeReviews} from '../scripts/ranking-review.js';
test('paired adjudication retains original reviews and blocks incomplete, altered and stale decisions',()=>{
 const a=preparePacket(source);
 a.items.forEach(i=>Object.assign(i,{grade:1,rationale:'Routine follow-up'}));
 const b=structuredClone(a);
 b.items.reverse();b.items[0].grade=3;b.items[0].rationale='Urgent dependency';
 const {packet,summary}=compareReviews(source,a,b);
 assert.equal(summary.disagreed,1);assert.equal(summary.matrix[1][3],1);
 assert.equal(packet.items.length,1);assert.equal(packet.items[0].key,b.items[0].key);
 assert.throws(()=>finalizeReviews(source,a,b,packet));
 Object.assign(packet.items[0],{grade:2,rationale:'Review before merge'});
 const result=finalizeReviews(source,a,b,packet);
 const adjudicated=result.prs.flatMap(p=>p.findings).filter(f=>f.reviewHistory.method==='adjudicated');
 assert.equal(adjudicated.length,1);assert.equal(adjudicated[0].grade,2);
 assert.equal(adjudicated[0].reviewHistory.reviewerB.grade,3);
 assert.equal(evaluateRanking(result).kind,'fixture');
 const stale=structuredClone(b);stale.items[0].rationale='Updated reason';
 assert.throws(()=>finalizeReviews(source,a,stale,packet));
 packet.items[0].evidence='altered';assert.throws(()=>finalizeReviews(source,a,b,packet));
});
test('unanimous submissions finalize directly with an empty decision packet',()=>{
 const a=preparePacket(source);a.items.forEach(i=>Object.assign(i,{grade:0,rationale:'No action'}));
 const {packet,summary}=compareReviews(source,a,a);
 assert.equal(summary.exactAgreement,1);assert.equal(packet.items.length,0);
 assert.equal(finalizeReviews(source,a,a,packet).agreement.agreed,a.items.length);
});
