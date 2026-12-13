import test from 'node:test';
import assert from 'node:assert/strict';
import {validatePolicy,evaluateRelease,evidenceDigest} from '../lib/releases.js';
const baseline={name:'Baseline',blockAt:'Critical',flagAt:'High',missingEvidence:'flag',requiredScanners:['semgrep','trivy','gitleaks']};
const imports=baseline.requiredScanners.map(scanner=>({scanner,scanner_errors:0,ignored_count:0,outcome:"empty",finding_count:0}));
test('policies reject invalid thresholds, empty scanners and unsafe missing-evidence choices',()=>{
 for(const patch of [{name:''},{blockAt:'none'},{blockAt:'Low',flagAt:'High'},{requiredScanners:[]},{requiredScanners:['semgrep','semgrep']},{requiredScanners:['unknown']},{missingEvidence:'allow'}])assert.throws(()=>validatePolicy({...baseline,...patch}));
 assert.deepEqual(validatePolicy(baseline).requiredScanners,['gitleaks','semgrep','trivy']);
});
test('decision matrix covers severity, triage status and missing evidence',()=>{
 let scenarios=0;
 for(const [severity,expected] of [['Critical','block'],['High','flag'],['Medium','allow'],['Low','allow'],['Info','allow'],['Unknown','flag']])for(const status of ['Open','Reviewing','Dismissed'])for(const evidence of ['complete','missing-flag','missing-block']){
  const policy={...baseline,missingEvidence:evidence==='missing-block'?'block':'flag'};
  const actual=evaluateRelease(policy,[{severity,status}],evidence==='complete'?imports:[]).decision;
  const triage=status==='Dismissed'?'flag':expected;
  const want=evidence==='missing-block'?'block':evidence==='missing-flag'&&triage==='allow'?'flag':triage;
  assert.equal(actual,want,`${severity}/${status}/${evidence}`);scenarios++;
 }
 assert.equal(scenarios,54);
});
test('blocking dominates flags regardless of order; errors and unsupported categories cannot allow',()=>{
 for(const rows of [[{severity:'Critical'},{severity:'Unknown'}],[{severity:'Unknown'},{severity:'Critical'}]])assert.equal(evaluateRelease(baseline,rows,imports).decision,'block');
 for(const key of ['scanner_errors','ignored_count'])assert.equal(evaluateRelease(baseline,[],imports.map(r=>({...r,[key]:r.scanner==='trivy'?1:0}))).decision,'flag');
 assert.equal(evaluateRelease(baseline,[],imports).decision,'allow');
 assert.equal(evaluateRelease(baseline,[],[]).decision,'flag');
});
test('evidence digest binds exact bytes and changes with evidence',()=>{
 const a=JSON.stringify({decision:'allow',commit:'a'.repeat(40)});
 assert.equal(evidenceDigest(a),evidenceDigest(a));assert.notEqual(evidenceDigest(a),evidenceDigest(a+' '));assert.notEqual(evidenceDigest(a),evidenceDigest(a.replace('allow','block')));
});
