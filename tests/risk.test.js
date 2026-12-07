import test from 'node:test';import assert from 'node:assert/strict';
import {validateRisk,scoreRisk,rankFindings} from '../lib/risk.js';
const base={changed:'unknown',reachable:'unknown',kev:'unknown',epss:null,note:'',version:0};
test('risk context validates evidence, ranges and concurrency versions',()=>{
 assert.deepEqual(validateRisk(base),base);
 for(const patch of [{changed:true},{epss:1.1},{epss:-.1},{epss:'0.5'},{epss:NaN},{version:-1},{version:1.5},{kev:'yes'},{note:'x'.repeat(2001)}])assert.throws(()=>validateRisk({...base,...patch}));
 assert.equal(validateRisk({...base,kev:'yes',note:'Advisory reviewed on 2026-11-18'}).kev,'yes');
});
test('priority bounds expose unknowns and remain bounded across 324 combinations',()=>{
 let cases=0;
 for(const severity of ['Critical','High','Medium','Low','Info','Unknown'])for(const changed of ['yes','no','unknown'])for(const reachable of ['yes','no','unknown'])for(const kev of ['yes','no','unknown'])for(const epss of [null,1]){
 const s=scoreRisk({severity},{changed,reachable,kev,epss});assert.ok(s.lower>=0&&s.upper<=100&&s.lower<=s.upper);assert.equal(s.lower===s.upper,s.missing.length===0);cases++;
 }assert.equal(cases,324);
 assert.deepEqual([scoreRisk({severity:'Critical'},{}).lower,scoreRisk({severity:'Critical'},{}).upper],[50,100]);
 assert.deepEqual([scoreRisk({severity:'Unknown'},{}).lower,scoreRisk({severity:'Unknown'},{}).upper],[0,100]);
 assert.equal(scoreRisk({severity:'High'},{changed:'yes',reachable:'no',kev:'yes',epss:.6}).lower,68);
});
test('conservative ordering is deterministic and does not mark dismissal fixed',()=>{
 const rows=[{id:'a',severity:'High',status:'Open',risk:{upper:85,lower:35}},{id:'b',severity:'Critical',status:'Open',risk:{upper:50,lower:50}},{id:'c',severity:'Critical',status:'Dismissed',risk:{upper:100,lower:50}}];
 assert.deepEqual(rankFindings(rows).map(x=>x.id),['a','b','c']);assert.deepEqual(rankFindings(rows,'severity').map(x=>x.id),['b','a','c']);assert.equal(rows[2].status,'Dismissed');
});
