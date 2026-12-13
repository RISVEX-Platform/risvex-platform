import test from 'node:test';
import assert from 'node:assert/strict';
import {dependencyIdentity, dependencyGroups} from '../lib/dependency-matches.js';

const base = {
  repository:'https://github.com/team/project', commit:'a'.repeat(40), file:'web/package-lock.json',
  scanner:'trivy', type:'npm', advisory:'CVE-2024-12345', pkg:'@scope/widget', version:'2.3.4'
};
const osv = {...base, scanner:'osv', type:'lockfile', ecosystem:'npm'};

test('dependency identity matches scanner observations only within the same release and package', () => {
  const key = dependencyIdentity(base).digest;
  assert.equal(dependencyIdentity(osv).digest,key);
  for (const change of [{repository:'https://github.com/team/other'},{file:'api/package-lock.json'},{commit:'b'.repeat(40)},{pkg:'widget'},{version:'2.3.5'},{advisory:'CVE-2024-12346'}]) {
    assert.notEqual(dependencyIdentity({...osv,...change}).digest,key);
  }
  for (const file of ['pnpm-lock.yaml','yarn.lock','npm-shrinkwrap.json']) {
    const type = {'pnpm-lock.yaml':'pnpm','yarn.lock':'yarn','npm-shrinkwrap.json':'npm'}[file];
    assert.equal(dependencyIdentity({...base,type,file}).digest,dependencyIdentity({...osv,file}).digest);
  }
});

test('matching excludes ambiguous source formats, advisory aliases and abbreviated commits', () => {
  for (const input of [{...base,commit:'a'.repeat(12)},{...base,type:'pip'},{...osv,ecosystem:'PyPI'},
    {...osv,type:'sbom'},{...osv,advisory:'scanner-specific'},{...base,scanner:'semgrep'},{...base,file:'image.tar'}]) {
    assert.equal(dependencyIdentity(input),null);
  }
  const ghsa = dependencyIdentity({...osv,advisory:'GHSA-c3h9-896r-86jm'});
  assert.ok(ghsa);
  assert.notEqual(ghsa.digest,dependencyIdentity(base).digest);
});

test('two distinct scanner sources are required and retain their own review states', () => {
  const row = {group_digest:'a',id:'1',scanner:'osv',severity:'Medium',status:'Open'};
  assert.deepEqual(dependencyGroups([row,{...row,id:'2'}]),[]);
  const other = {...row,id:'3',scanner:'trivy',severity:'High',status:'Reviewing'};
  const result = dependencyGroups([row,other,{...row,group_digest:'b'}]);
  assert.equal(result.length,1);
  assert.deepEqual(result[0].observations.map(x=>[x.id,x.scanner,x.status]),[['1','osv','Open'],['3','trivy','Reviewing']]);
});

test('single explicit CVE alias is scoped and exact Trivy IDs take precedence',()=>{
  const github = {...osv,advisory:'GHSA-c3h9-896r-86jm'};
  const alias = dependencyIdentity({...github,aliases:[base.advisory]});
  assert.equal(alias.aliasDigest,dependencyIdentity(base).digest);
  assert.equal(dependencyIdentity({...github,aliases:[base.advisory,'CVE-2024-67890']}).aliasDigest,undefined);
  const different = dependencyIdentity({...github,file:'other/package-lock.json',aliases:[base.advisory]});
  assert.notEqual(different.aliasDigest,alias.aliasDigest);
  const obs={id:'o',group_digest:alias.digest,alias_digest:alias.aliasDigest,scanner:'osv'};
  const cve={id:'t1',group_digest:alias.aliasDigest,scanner:'trivy'};
  const exact={id:'t2',group_digest:alias.digest,scanner:'trivy'};
  assert.deepEqual(dependencyGroups([obs,cve,exact])[0].observations.map(x=>x.id),['o','t2']);
});
