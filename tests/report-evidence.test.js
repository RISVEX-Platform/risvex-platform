import test from 'node:test';
import assert from 'node:assert/strict';
import {prepareReports, coverageIssue} from '../lib/report-evidence.js';
import {normalizeReport} from '../lib/findings.js';
import {evaluateRelease} from '../lib/releases.js';

const target = {repository:'https://github.com/example/demo', commit:'A'.repeat(40)};
const semgrep = {scanner:'semgrep',report:{version:'1.90.1',results:[],errors:[]}};
const trivy = {scanner:'trivy',report:{Results:[{Target:'package-lock.json',Vulnerabilities:[]}]}};
const osv = {scanner:'osv',report:{results:[]}};
const sample = {RuleID:'example',File:'src/index.js',StartLine:4,Secret:'discard-me',Match:'discard-me'};
const gitleaks = {scanner:'gitleaks',scannerVersion:'8.30.1',report:[sample,sample]};
const prepare = (...reports) => prepareReports({...target,reports},normalizeReport);
const evidence = report => ({scanner:report.scanner,scanner_errors:report.errors,
  ignored_count:report.ignored,outcome:report.outcome,finding_count:report.rows.length});
const baseline = {requiredScanners:['semgrep'],missingEvidence:'flag',blockAt:'Critical',flagAt:'High'};

test('one commit accepts distinct scanner reports, drops secret values and counts duplicates once',()=>{
  const reports=prepare(semgrep,trivy,osv,gitleaks);
  assert.ok(reports.every(x=>x.commit===target.commit.toLowerCase() && x.repository===target.repository));
  assert.deepEqual(reports.map(x=>x.outcome),['empty','empty','empty','findings']);
  assert.deepEqual(reports.map(x=>x.scannerVersion),['1.90.1',null,null,'8.30.1']);
  assert.equal(reports[3].duplicates,1);
  assert.equal(reports[3].rows.length,1);
  assert.ok(!JSON.stringify(reports).includes('discard-me'));
  assert.ok(reports.every(r=>/^[a-f0-9]{64}$/.test(r.reportDigest)));
  assert.ok(reports.every(r=>coverageIssue(evidence(r))===null));
});

test('legacy single-report clients still import short commits with the default scanner',()=>{
  const [entry]=prepareReports({...target,commit:'a'.repeat(7),report:semgrep.report},normalizeReport);
  assert.equal(entry.scanner,'semgrep');
  assert.equal(entry.outcome,'empty');
});

test('reject ambiguous targets, repeated scanners, invalid versions and over-budget batches',()=>{
  for(const body of [null,{}, {...target,reports:[]}, {...target,reports:[semgrep,semgrep]},
    {...target,reports:[semgrep],report:{}},{...target,commit:'abcdef1',reports:[semgrep]},
    {...target,reports:[semgrep,{...osv,commit:'b'.repeat(40)}]},
    {...target,reports:[{...trivy,repository:target.repository}]},
    {...target,...semgrep,scannerVersion:'0.2.0'}, {...target,...osv,scannerVersion:'text'},
    {...target,...semgrep,status:'failed'}, {...target,...trivy,status:'stopped'},
    {...target,scanner:'osv',status:'failed',report:null}])
    assert.throws(()=>prepareReports(body,normalizeReport),{status:400});
  const copies=Array(500).fill(sample);
  const finding={check_id:'example',path:'index.js',start:{line:1},extra:{severity:'INFO',message:'test'}};
  assert.throws(()=>prepare({...gitleaks,report:copies},{scanner:'semgrep',report:{results:[finding],errors:[]}}),/500/);
});

test('malformed errors or category lists cannot present empty coverage',()=>{
  for(const entry of [
    {scanner:'semgrep',report:{results:[],errors:'not available'}},
    {scanner:'semgrep',report:{results:[],errors:[],paths:{scanned:'none'}}},
    {scanner:'trivy',report:{Results:[{}]}},
    {scanner:'trivy',report:{Results:[{Target:'package-lock.json',Secrets:{}}]}},
    {scanner:'osv',report:{results:[],errors:{}}}
  ])assert.throws(()=>prepare(entry),{status:400});
  const [partial,unsupported,diagnostic]=prepare(
    {scanner:'semgrep',report:{results:[],errors:[{message:'discard-me'}]}},
    {scanner:'trivy',report:{Results:[{Target:'lockfile',Secrets:[{Match:'discard-me'}]}]}},
    {scanner:'osv',report:{results:[],error:'discard-me'}});
  for(const entry of [partial,unsupported,diagnostic]){
    assert.equal(entry.outcome,'incomplete');
    assert.ok(!JSON.stringify(entry).includes('discard-me'));
  }
});

test('coverage distinguishes failed, missing, unknown, incomplete and zero-result reports',()=>{
  const [failed]=prepare({scanner:'semgrep',status:'failed'});
  assert.equal(failed.outcome,'failed');
  for(const [input,state] of [
    [undefined,'missing'],[evidence(failed),'failed'],
    [evidence(prepare({scanner:'semgrep',report:{results:[]}})[0]),'unknown'],
    [evidence(prepare({scanner:'semgrep',report:{results:[],errors:[],paths:{scanned:[]}}})[0]),'unknown'],
    [evidence(prepare({scanner:'semgrep',report:{results:[],errors:[{}]}})[0]),'incomplete'],
    [{scanner:'semgrep',scanner_errors:0,ignored_count:0},'unknown'],
    [{...evidence(prepare(semgrep)[0]),scanner_errors:null},'unknown'],
    [{...evidence(prepare(semgrep)[0]),finding_count:2},'unknown'],
    [evidence(prepare(semgrep)[0]),null]
  ]){
    assert.equal(coverageIssue(input),state);
    for(const missingEvidence of ['flag','block']){
      const result=evaluateRelease({...baseline,missingEvidence},[],input?[input]:[]);
      assert.equal(result.decision,state?missingEvidence:'allow');
    }
  }
});

test('advisory groups without matching OSV details cannot look like a clean lockfile',()=>{
  const [entry]=prepare({scanner:'osv',report:{results:[{
    source:{type:'lockfile',path:'package-lock.json'},
    packages:[{package:{name:'example',ecosystem:'npm',version:'1.0'},groups:[{ids:['EXAMPLE-1']}]}]
  }]}});
  assert.equal(entry.outcome,'incomplete');
  assert.equal(entry.errors,1);
});
