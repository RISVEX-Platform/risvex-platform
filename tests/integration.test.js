import test from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import inject from 'light-my-request';
// Uses isolated disposable rows in the configured database; never existing user records.
const enabled=Boolean(process.env.DB_NAME&&process.env.DB_USER);
test('database-backed authentication, CSRF, expiry, token replay and tenant isolation',{skip:!enabled},async()=>{
 process.env.NODE_ENV='test';process.env.APP_URL='http://localhost';
 // Test flow never sends email. Delivery itself needs a separate mailbox acceptance test.
 delete process.env.SMTP_PASS;
 const {app,init}=await import('../server.js');const {query,pool}=await import('../lib/database.js');const {hashPassword,token,digest}=await import('../lib/security.js');await init();
 // Inject requests in-process: Hostinger build workers do not expose temporary listeners.
 const ids=[randomUUID(),randomUUID(),randomUUID()],addresses=ids.map(id=>`test-${id}@example.invalid`),pass='test-only passphrase '+randomUUID();const sessions=[];
 async function client(){let cookie='',csrf='';return {async call(url,method='GET',data={},override={}){const options={method,headers:{'Content-Type':'application/json','Origin':'http://localhost',...(cookie?{Cookie:cookie}:{}),...(csrf?{'X-CSRF-Token':csrf}:{}),...override},...(method==='GET'?{}:{body:JSON.stringify(data)})};const response=await inject(app,{method,url,headers:options.headers,payload:options.body});const res={status:response.statusCode,headers:{get:k=>{const v=response.headers[k];return Array.isArray(v)?v[0]:v;}},json:async()=>response.json()};const set=res.headers.get('set-cookie');if(set){cookie=set.split(';')[0];const sid=cookie.split('=')[1];if(sid)sessions.push(digest(sid));}const body=await res.json();if(body.csrf)csrf=body.csrf;return {status:res.status,body,headers:res.headers};}};}
 try{
 const h=await hashPassword(pass);for(let i=0;i<3;i++)await query('INSERT INTO users(id,email,name,password_hash,verified) VALUES (?,?,?,?,?)',[ids[i],addresses[i],'Disposable test',h,i<2]);
 const a=await client(),b=await client();assert.equal((await a.call('/api/bootstrap')).status,200);assert.equal((await b.call('/api/bootstrap')).status,200);
 assert.equal((await a.call('/api/account')).status,401);
 assert.equal((await a.call('/api/account/dependency-matches')).status,401);
 assert.equal((await a.call('/api/account/github/')).status,401);
 assert.equal((await a.call('/api/account/github/start','POST',{})).status,401);

 assert.equal((await a.call('/api/auth/login','POST',{email:addresses[0],password:pass},{Origin:'https://evil.invalid'})).status,403);
 assert.equal((await a.call('/api/auth/login','POST',{email:addresses[0],password:pass},{'X-CSRF-Token':'wrong'})).status,403);
 assert.equal((await a.call('/api/auth/login','POST',{email:addresses[0],password:'incorrect'})).status,401);
 assert.equal((await a.call('/api/auth/login','POST',{email:addresses[2],password:pass})).status,401);
 assert.equal((await a.call('/api/auth/login','POST',{email:addresses[0],password:pass})).status,200);await a.call('/api/bootstrap');
 assert.equal((await b.call('/api/auth/login','POST',{email:addresses[1],password:pass})).status,200);await b.call('/api/bootstrap');

 assert.equal((await a.call('/api/account/github/repositories','POST',{url:'https://github.com/some/project'},{'X-CSRF-Token':'invalid'})).status,403);
 assert.equal((await a.call('/api/admin/github/member-access','POST',{})).status,403);
 assert.equal((await a.call('/api/account/repositories','POST',{url:'https://github.com/example/test-repository'})).status,200);
 const mine=await a.call('/api/account'),other=await b.call('/api/account');assert.equal(mine.body.repositories.length,1);assert.equal(other.body.repositories.length,0);
 assert.equal((await b.call('/api/account/repositories/'+mine.body.repositories[0].id,'DELETE')).status,404);
 if(process.env.RISVEX_LIVE_GATE_TEST==='1'){
   // Read-only upstream acceptance and owner-scoped writes to the disposable workspace.
   const live=await a.call('/api/account/github/repositories','POST',{url:'https://github.com/octocat/Hello-World',access:'public'});
   assert.equal(live.status,200,live.body.error);
   const saved=await a.call('/api/account/github/');
   const github=saved.body.repositories.find(r=>r.id===live.body.id);
   assert.equal(github.name.toLowerCase(),'octocat/hello-world');assert.equal(github.visibility,'public');assert.ok(github.default_branch&&github.checked_at);
   assert.equal((await b.call('/api/account/github/repositories/'+github.id+'/refresh','POST',{})).status,404);
   assert.equal((await a.call('/api/account/repositories/'+github.id,'DELETE',{})).status,200);
 }
 const preflight=await inject(app,{method:'OPTIONS',url:'/api/bootstrap',headers:{Origin:'https://user.risvex.io','Access-Control-Request-Method':'POST'}});assert.equal(preflight.statusCode,204);assert.equal(preflight.headers['access-control-allow-origin'],'https://user.risvex.io');assert.equal(preflight.headers['access-control-allow-credentials'],'true');
 const cross=await a.call('/api/account','GET',{}, {Origin:'https://app.risvex.io'});assert.equal(cross.status,200);assert.equal(cross.headers.get('access-control-allow-origin'),'https://app.risvex.io');
 assert.equal((await a.call('/api/account','GET',{}, {Origin:'https://inbox.risvex.io'})).status,403);
 const ticket=await a.call('/api/support/tickets','POST',{name:'Disposable test',email:addresses[0],topic:'Test support',message:'This is an isolated test message.'},{Origin:'https://support.risvex.io'});assert.equal(ticket.status,201);const tid=ticket.body.id;
 assert.equal((await a.call('/api/support/tickets/'+tid)).status,200);
 assert.equal((await b.call('/api/support/tickets/'+tid)).status,404);
 assert.equal((await b.call('/api/support/tickets/'+tid+'/messages','POST',{message:'Unauthorized reply'})).status,404);
 assert.equal((await a.call('/api/support/tickets/'+tid+'/messages','POST',{message:'Second test message'})).status,200);
 assert.equal((await a.call('/api/support/tickets/'+tid)).body.messages.length,2);
 await query('DELETE FROM support_messages WHERE ticket_id=?',[tid]);await query('DELETE FROM support_tickets WHERE id=?',[tid]);
 assert.equal((await a.call('/api/account/profile','POST',{name:'Updated test',organization:'Test org'})).status,200);
 const report={repository:'https://github.com/example/test-repository',commit:'abcdef012345',report:{results:[{check_id:'test.rule',path:'src/test.py',start:{line:3,col:1},extra:{message:'Test import finding',severity:'HIGH',lines:'not retained'}}]}};
 assert.equal((await a.call('/api/account/findings/import','POST',report)).body.inserted,1);
 assert.equal((await a.call('/api/account/findings/import','POST',report)).body.inserted,0);
 const findings=await a.call('/api/account/findings');assert.equal(findings.body.findings.length,1);assert.equal((await b.call('/api/account/findings')).body.findings.length,0);
 const repoId=mine.body.repositories[0].id;
 const zero=await b.call('/api/account/overview');
 assert.deepEqual(zero.body,{counts:{repositories:0,imports:0,openFindings:0,checks:0},imports:[],checks:[]});
 const dashboard=await a.call('/api/account/overview');
 assert.deepEqual(dashboard.body.counts,{repositories:1,imports:2,openFindings:1,checks:0});
 assert.equal(dashboard.body.imports[0].repository_url,report.repository);
 for(const view of ['findings','imports']){
   assert.equal((await b.call('/api/account/'+view+'?repositoryId='+repoId)).status,404);
   assert.equal((await a.call('/api/account/'+view+'?repositoryId=invalid')).status,400);
   assert.equal((await a.call('/api/account/'+view+'?repositoryId='+repoId)).body[view].length,view==='imports'?2:1);
 }
 await a.call('/api/account/repositories','POST',{url:'https://github.com/another/scope-fixture'});
 const foreignRepo=(await a.call('/api/account')).body.repositories.find(row=>row.url.endsWith('/scope-fixture'));
 for(const view of ['findings','imports'])assert.equal((await a.call('/api/account/'+view+'?repositoryId='+foreignRepo.id)).body[view].length,0);
 await a.call('/api/account/repositories/'+foreignRepo.id,'DELETE',{});
 const fid=findings.body.findings[0].id;assert.equal((await b.call('/api/account/findings/'+fid+'/status','POST',{status:'Dismissed'})).status,404);
 assert.equal((await a.call('/api/account/findings/'+fid+'/status','POST',{status:'Verified'})).status,400);
 assert.equal((await a.call('/api/account/findings/'+fid+'/status','POST',{status:'Reviewing'})).status,200);
 assert.equal((await a.call('/api/account/findings')).body.findings[0].status,'Reviewing');
 const trivy={...report,scanner:'trivy',report:{Results:[{Target:'package-lock.json',Vulnerabilities:[{VulnerabilityID:'CVE-TEST',PkgName:'sample',InstalledVersion:'1.0',Severity:'UNKNOWN'}]}]}};
 assert.equal((await a.call('/api/account/findings/import','POST',trivy)).body.inserted,1);
 assert.equal((await a.call('/api/account/findings/import','POST',trivy)).body.inserted,0);
 const leaks={...report,scanner:'gitleaks',report:[{RuleID:'sample-token',File:'src/config.js',StartLine:1,Secret:'MUST_NOT_PERSIST',Match:'MUST_NOT_PERSIST'}]};
 assert.equal((await a.call('/api/account/findings/import','POST',leaks)).body.inserted,1);
 const imported=await a.call('/api/account/findings');assert.equal(imported.body.findings.length,3);assert.ok(!JSON.stringify(imported.body).includes('MUST_NOT_PERSIST'));assert.equal((await b.call('/api/account/findings')).body.findings.length,0);



 const releaseRepo='https://github.com/example/release-checks',releaseCommit='a'.repeat(40);
 const policyBody={name:'Release baseline',blockAt:'Critical',flagAt:'High',missingEvidence:'flag',requiredScanners:['semgrep']};
 const provenance=await a.call('/api/account/imports');assert.equal(provenance.status,200);assert.ok(provenance.body.imports.length>=3);assert.ok(provenance.body.imports.every(x=>/^[a-f0-9]{64}$/.test(x.report_digest)));assert.equal((await b.call('/api/account/imports')).body.imports.length,0);assert.equal((await a.call('/api/account/imports?before=invalid')).status,400);const oldest=provenance.body.imports.at(-1).id;assert.equal((await a.call('/api/account/imports?before='+oldest)).body.imports.length,0);assert.ok(!JSON.stringify(provenance.body).includes('MUST_NOT_PERSIST'));
 const policyResult=await a.call('/api/account/release-policies','POST',policyBody);assert.equal(policyResult.status,201);
 const policyId=policyResult.body.id;assert.equal((await b.call('/api/account/release-policies')).body.policies.length,0);
 const evaluate={repository:releaseRepo,commit:releaseCommit,policyId};
 assert.equal((await b.call('/api/account/release-checks','POST',evaluate)).status,404);
 assert.equal((await a.call('/api/account/release-checks','POST',{...evaluate,commit:'abcdef1'})).status,400);
 assert.equal((await a.call('/api/account/release-checks','POST',evaluate,{'X-CSRF-Token':'wrong'})).status,403);
 const missing=await a.call('/api/account/release-checks','POST',evaluate);assert.equal(missing.status,201);assert.equal(missing.body.snapshot.decision,'flag');
 const clean={repository:releaseRepo,commit:releaseCommit,scanner:'semgrep',report:{results:[],errors:[]}};
 assert.equal((await a.call('/api/account/findings/import','POST',clean)).status,200);
 const clear=await a.call('/api/account/release-checks','POST',evaluate);assert.equal(clear.body.snapshot.decision,'allow');
 const issue={...clean,report:{results:[{check_id:'release.critical',path:'src/app.js',start:{line:1,col:1},extra:{severity:'CRITICAL',message:'Review required'}}],errors:[]}};
 await a.call('/api/account/findings/import','POST',issue);
 const blocked=await a.call('/api/account/release-checks','POST',evaluate);assert.equal(blocked.body.snapshot.decision,'block');
 await a.call('/api/account/findings/import','POST',clean);
 assert.equal((await a.call('/api/account/release-checks','POST',evaluate)).body.snapshot.decision,'block');
 const checkId=blocked.body.snapshot.id;
 assert.equal((await b.call('/api/account/release-checks/'+checkId)).status,404);
 assert.equal((await b.call('/api/account/release-checks/'+checkId+'/export')).status,404);
 assert.equal((await b.call('/api/account/release-checks')).body.checks.length,0);
 const {evidenceDigest}=await import('../lib/releases.js');
 const exp=await a.call('/api/account/release-checks/'+checkId+'/export');assert.equal(exp.status,200);assert.equal(evidenceDigest(JSON.stringify(exp.body)),blocked.body.digest);

 const riskBefore=await a.call('/api/account/risk');assert.equal(riskBefore.status,200);
 const riskId=blocked.body.snapshot.findings[0].id;
 assert.equal(riskBefore.body.findings.find(x=>x.id===riskId).risk.upper,100);
 const context={changed:'yes',reachable:'no',kev:'no',epss:0.1,note:'Reviewed source and advisory on 2026-11-18',version:0};
 assert.equal((await b.call('/api/account/findings/'+riskId+'/context','POST',context)).status,404);
 assert.equal((await b.call('/api/account/risk')).body.findings.length,0);
 assert.equal((await a.call('/api/account/findings/'+riskId+'/context','POST',context,{'X-CSRF-Token':'wrong'})).status,403);
 assert.equal((await a.call('/api/account/findings/'+riskId+'/context','POST',{...context,note:''})).status,400);
 assert.equal((await a.call('/api/account/findings/'+riskId+'/context','POST',context)).body.version,1);
 assert.equal((await a.call('/api/account/findings/'+riskId+'/context','POST',context)).status,409);
 const ranked=await a.call('/api/account/risk'),updated=ranked.body.findings.find(x=>x.id===riskId);assert.equal(updated.risk.lower,65.5);assert.equal(updated.risk.upper,65.5);assert.equal(updated.context.note,context.note);
 const withContext=await a.call('/api/account/release-checks','POST',evaluate);assert.equal(withContext.body.snapshot.findings[0].risk.lower,65.5);assert.equal(withContext.body.snapshot.decision,'block');
 await a.call('/api/account/findings/'+riskId+'/context','POST',{...context,changed:'no',version:1});
 assert.equal((await a.call('/api/account/release-checks/'+withContext.body.snapshot.id)).body.snapshot.findings[0].riskContext.changed,'yes');
 const id=blocked.body.snapshot.findings[0].id;
 await a.call('/api/account/findings/'+id+'/status','POST',{status:'Dismissed'});
 assert.equal((await a.call('/api/account/release-checks','POST',evaluate)).body.snapshot.decision,'flag');
 assert.equal((await a.call('/api/account/release-checks/'+checkId)).body.snapshot.findings[0].status,'Open');
 const withChecks=await a.call('/api/account/overview');
 assert.ok(withChecks.body.counts.checks>=3);assert.equal(withChecks.body.checks.length,3);
 assert.ok(withChecks.body.checks.every(row=>['flag','block','allow'].includes(row.decision)));
 assert.equal((await b.call('/api/account/overview')).body.checks.length,0);
 const otherCommit=await a.call('/api/account/release-checks','POST',{...evaluate,commit:'b'.repeat(40)});assert.equal(otherCommit.body.snapshot.decision,'flag');

 const osvInput={repository:releaseRepo,commit:'c'.repeat(40),scanner:'osv',report:{results:[{source:{path:'package-lock.json',type:'lockfile'},packages:[{package:{name:'alpha',version:'1.0',ecosystem:'npm'},vulnerabilities:[{id:'GHSA-example',details:'OSV_PRIVATE_DETAIL'}],groups:[{ids:['GHSA-example'],max_severity:'9.5'}]}]}]}};
 assert.equal((await a.call('/api/account/findings/import','POST',osvInput)).body.inserted,1);
 assert.equal((await a.call('/api/account/findings/import','POST',osvInput)).body.duplicates,1);
 assert.ok(!JSON.stringify((await a.call('/api/account/findings')).body).includes('OSV_PRIVATE_DETAIL'));
 const osvPolicy=await a.call('/api/account/release-policies','POST',{...policyBody,requiredScanners:['osv']});assert.equal(osvPolicy.status,201);
 const osvCheck=await a.call('/api/account/release-checks','POST',{repository:releaseRepo,commit:osvInput.commit,policyId:osvPolicy.body.id});assert.equal(osvCheck.body.snapshot.decision,'block');assert.equal(osvCheck.body.snapshot.imports[0].scanner,'osv');
 assert.equal((await b.call('/api/account/findings')).body.findings.length,0);
 // Pair two separately imported reports, then backfill a pre-upgrade finding on re-import.
 const matchingOSV=structuredClone(osvInput);
 matchingOSV.report.results[0].packages[0].vulnerabilities[0].id='CVE-2024-12345';
 matchingOSV.report.results[0].packages[0].groups[0].ids=['CVE-2024-12345'];
 const matchingTrivy={...trivy,repository:releaseRepo,commit:osvInput.commit,report:{Results:[{Target:'package-lock.json',Type:'npm',Vulnerabilities:[{VulnerabilityID:'CVE-2024-12345',PkgName:'alpha',InstalledVersion:'1.0',Severity:'HIGH'}]}]}};
 const matches='/api/account/dependency-matches';
 assert.equal((await a.call('/api/account/findings/import','POST',matchingOSV)).body.inserted,1);
 assert.deepEqual((await a.call(matches)).body.groups,[]);
 assert.equal((await a.call('/api/account/findings/import','POST',matchingTrivy)).body.inserted,1);
 const [pair]=(await a.call(matches)).body.groups;
 assert.equal(pair.package,'alpha');assert.equal(pair.commit,osvInput.commit);
 assert.deepEqual(pair.observations.map(x=>[x.scanner,x.severity]),[['osv','Critical'],['trivy','High']]);
 assert.deepEqual((await b.call(matches)).body.groups,[]);
 assert.deepEqual((await a.call(matches+'?repositoryId='+repoId)).body.groups,[]);
 assert.equal((await b.call(matches+'?repositoryId='+repoId)).status,404);
 await query('DELETE FROM dependency_observations WHERE finding_id=?',[pair.observations[1].id]);
 assert.deepEqual((await a.call(matches)).body.groups,[]);
 const backfill=await a.call('/api/account/findings/import','POST',matchingTrivy);
 assert.equal(backfill.body.inserted,0);assert.equal(backfill.body.duplicates,1);
 assert.equal((await a.call(matches)).body.groups[0].observations.length,2);
 const aliasInput=structuredClone(matchingOSV);
 aliasInput.commit='d'.repeat(40);
 const advisory=aliasInput.report.results[0].packages[0].vulnerabilities[0];
 advisory.aliases=[advisory.id];advisory.id='GHSA-c3h9-896r-86jm';
 const untyped=structuredClone(matchingTrivy);untyped.commit=aliasInput.commit;delete untyped.report.Results[0].Type;
 assert.equal((await a.call('/api/account/findings/import','POST',aliasInput)).body.inserted,1);
 assert.equal((await a.call('/api/account/findings/import','POST',untyped)).body.inserted,1);
 const aliasPair=(await a.call(matches)).body.groups.find(group=>group.commit===aliasInput.commit);
 assert.equal(aliasPair.advisory,'CVE-2024-12345');assert.equal(aliasPair.observations.length,2);
 assert.deepEqual((await b.call(matches)).body.groups,[]);
 advisory.aliases.push('CVE-2024-54321');
 assert.equal((await a.call('/api/account/findings/import','POST',aliasInput)).body.duplicates,1);
 assert.ok(!(await a.call(matches)).body.groups.some(group=>group.commit===aliasInput.commit));

 // Batch storage, history, new release decisions and existing snapshots must agree.
 const batch={repository:releaseRepo,commit:'e'.repeat(40),reports:[
   {scanner:'semgrep',report:{version:'1.90.1',results:[],errors:[]}},
   {scanner:'gitleaks',scannerVersion:'8.30.1',status:'failed'},
   {scanner:'trivy',report:{Results:[{Target:'package-lock.json',Secrets:[{Match:'PRIVATE_FIXTURE'}]}]}},
   {scanner:'osv',report:{results:[]}}
 ]};
 const postBatch=body=>b.call('/api/account/findings/import','POST',body);
 const savedPolicy=await b.call('/api/account/release-policies','POST',{...policyBody,requiredScanners:['semgrep','gitleaks']});
 const checkBatch=async()=> (await b.call('/api/account/release-checks','POST',
   {repository:batch.repository,commit:batch.commit,policyId:savedPolicy.body.id})).body.snapshot;
 assert.equal((await b.call('/api/account/findings/import','POST',batch,{'X-CSRF-Token':'bad'})).status,403);
 assert.equal((await postBatch({...batch,reports:[batch.reports[0],{scanner:'osv',report:{}}]})).status,400);
 assert.equal((await b.call('/api/account/imports')).body.imports.length,0);
 const receipt=await postBatch(batch);
 assert.equal(receipt.status,200);
 const history=(await b.call('/api/account/imports')).body.imports;
 assert.equal(history.length,4);
 assert.ok(history.every(r=>r.batch_id===receipt.body.batchId));
 assert.ok(!JSON.stringify(history).includes('PRIVATE_FIXTURE'));
 assert.ok(!(await a.call('/api/account/imports')).body.imports.some(r=>r.batch_id===receipt.body.batchId));
 const incomplete=await checkBatch();
 assert.equal(incomplete.decision,'flag');
 assert.ok(incomplete.reasons.some(x=>x.includes('failed')));
 assert.equal(incomplete.imports.find(r=>r.scanner==='semgrep').scanner_version,'1.90.1');
 const failure=incomplete.imports.find(r=>r.scanner==='gitleaks');
 assert.equal(failure.report_digest,null);
 assert.equal(failure.finding_count,null);
 assert.equal((await postBatch({...batch,reports:[{scanner:'gitleaks',report:[]}]})).status,200);
 assert.equal((await checkBatch()).decision,'allow');
 const first=(await b.call('/api/account/release-checks/'+incomplete.id)).body.snapshot;
 assert.deepEqual(first,incomplete);
 // Simulate an import retained from an older deployment, without its metadata.
 const old=history.find(r=>r.scanner==='semgrep');
 await query('DELETE FROM report_provenance WHERE import_id=? AND batch_id=?',[old.id,receipt.body.batchId]);
 const legacy=await checkBatch();
 assert.equal(legacy.decision,'flag');
 assert.equal(legacy.imports.find(r=>r.scanner==='semgrep').outcome,'unknown');
 assert.equal((await a.call('/api/admin/overview')).status,403);
 await query('INSERT INTO admin_members(user_id) VALUES(?)',[ids[0]]);
 assert.equal((await a.call('/api/admin/overview')).status,200);
 assert.equal((await b.call('/api/admin/overview')).status,403);
 assert.equal((await b.call('/api/admin/github/events')).status,403);
 const activity=await a.call('/api/admin/github/events');
 assert.equal(activity.status,200);
 assert.ok(Array.isArray(activity.body.events)&&Array.isArray(activity.body.revisions));
 assert.equal((await a.call('/api/admin/overview','GET',{}, {Origin:'https://support.risvex.io'})).status,403);
 assert.equal((await a.call('/api/admin/smtp','POST',{})).status,403);
 assert.equal((await a.call('/api/admin/unlock','POST',{password:pass},{'X-CSRF-Token':'wrong'})).status,403);
 assert.equal((await a.call('/api/admin/unlock','POST',{password:'wrong'})).status,401);
 assert.equal((await a.call('/api/admin/unlock','POST',{password:pass})).status,200);
 assert.equal((await a.call('/api/admin/smtp','POST',{host:'127.0.0.1',port:465})).status,400);
 const settings=await a.call('/api/admin/overview');assert.equal(settings.body.smtp.pass,undefined);assert.equal(settings.body.github.privateKey,undefined);
 const st=await b.call('/api/support/tickets','POST',{name:'Account owner',email:addresses[1],topic:'Admin conversation',message:'A private support request.'});
 assert.equal((await a.call('/api/support/tickets/'+st.body.id)).status,200);
 assert.equal((await a.call('/api/support/tickets/'+st.body.id+'/messages','POST',{message:'Administrator reply'})).status,200);
 assert.equal((await b.call('/api/support/tickets/'+st.body.id)).body.messages[1].author,'staff');
 assert.equal((await a.call('/api/admin/tickets/'+st.body.id+'/status','POST',{status:'closed'})).status,200);
 await query('DELETE FROM support_messages WHERE ticket_id=?',[st.body.id]);await query('DELETE FROM support_tickets WHERE id=?',[st.body.id]);
 await query('UPDATE admin_reauth SET expires_at=DATE_SUB(UTC_TIMESTAMP(),INTERVAL 1 SECOND) WHERE session_id IN (SELECT id FROM sessions WHERE user_id=?)',[ids[0]]);
 assert.equal((await a.call('/api/admin/smtp','POST',{})).status,403);

 const {consumeOtp,otpDigest,requireOtp,binding}=await import('../lib/otp.js');
 const otpSession=sessions.at(-1),otpId=token(),otpCode='01234567';
 await query('INSERT INTO email_otp(id,user_id,session_id,purpose,binding,code_hash,expires_at) VALUES(?,?,?,?,?,?,DATE_ADD(UTC_TIMESTAMP(),INTERVAL 10 MINUTE))',[otpId,ids[0],otpSession,'login','bound',otpDigest(otpId,otpCode)]);
 const attempt={id:otpId,code:otpCode,userId:ids[0],sessionId:otpSession,purpose:'login',bound:'bound'};
 await assert.rejects(consumeOtp({...attempt,userId:ids[1]}));await assert.rejects(consumeOtp({...attempt,sessionId:'other'}));await assert.rejects(consumeOtp({...attempt,purpose:'password-change'}));
 await assert.rejects(consumeOtp({...attempt,code:'99999999'}));assert.equal((await query('SELECT attempts FROM email_otp WHERE id=?',[otpId]))[0].attempts,1);
 await consumeOtp(attempt);await assert.rejects(consumeOtp(attempt));
 const locked=token();await query('INSERT INTO email_otp(id,user_id,session_id,purpose,binding,code_hash,expires_at) VALUES(?,?,?,?,?,?,DATE_ADD(UTC_TIMESTAMP(),INTERVAL 10 MINUTE))',[locked,ids[0],otpSession,'login','bound',otpDigest(locked,otpCode)]);
 for(let i=0;i<5;i++)await assert.rejects(consumeOtp({...attempt,id:locked,code:'99999999'}));await assert.rejects(consumeOtp({...attempt,id:locked}));
 const expiredCodeId=token();await query('INSERT INTO email_otp(id,user_id,session_id,purpose,binding,code_hash,expires_at) VALUES(?,?,?,?,?,?,DATE_SUB(UTC_TIMESTAMP(),INTERVAL 1 SECOND))',[expiredCodeId,ids[0],otpSession,'login','bound',otpDigest(expiredCodeId,otpCode)]);await assert.rejects(consumeOtp({...attempt,id:expiredCodeId}));
 const oldMail=Object.fromEntries(['SMTP_HOST','SMTP_USER','SMTP_PASS','MAIL_FROM'].map(k=>[k,process.env[k]]));
 Object.assign(process.env,{SMTP_HOST:'smtp.example.invalid',SMTP_USER:'x@example.invalid',SMTP_PASS:'not-real',MAIL_FROM:'x@example.invalid'});
 try{const user={id:ids[0],email:addresses[0],password_hash:'binding-hash'},req={session:{id:otpSession},body:{action:'test'}};let challenge,sent,throttles=0;const response={status(n){assert.equal(n,202);return this;},json(b){challenge=b;}};
 assert.equal(await requireOtp(req,response,user,'login',async()=>{throttles++;},{force:true,send:async(to,kind,data)=>{assert.equal(to,addresses[0]);assert.equal(kind,'otp');sent=data.code;}}),false);assert.equal(throttles,1);assert.ok(challenge.otpRequired);assert.ok(!JSON.stringify(challenge).includes(sent));
 const first=challenge.otpId;await requireOtp(req,response,user,'login',async()=>{}, {force:true,send:async()=>{}});assert.equal((await query('SELECT id FROM email_otp WHERE id=?',[first])).length,0);
 await assert.rejects(requireOtp(req,response,user,'login',async()=>{}, {force:true,send:async()=>{throw Error('delivery failed');}}));assert.equal((await query('SELECT id FROM email_otp WHERE user_id=? AND session_id=? AND purpose=?',[ids[0],otpSession,'login'])).length,0);

 // Exercise registration through the public HTTP handlers. Capture only the disposable mailbox.
 const nodemailer = (await import('nodemailer')).default;
 const signupEmail = 'signup-'+randomUUID()+'@example.invalid';
 const details = {name:'New member',email:signupEmail,password:pass,acceptTerms:true};
 const originalTransport = nodemailer.createTransport;
 let delivered;
 nodemailer.createTransport = () => ({
   async sendMail(mail) {
     assert.equal(mail.to, signupEmail);
     delivered = mail.text.match(/Your code: (\d{8})/)[1];
   }
 });
 try {
   const newcomer = await client();
   await newcomer.call('/api/bootstrap');
   const anonymousSession = sessions.at(-1);
   const firstStep = await newcomer.call('/api/auth/register','POST',details);
   assert.equal(firstStep.status,202);
   assert.ok(firstStep.body.otpId && delivered);
   assert.equal(firstStep.headers.get('set-cookie'),undefined);
   assert.equal((await newcomer.call('/api/account')).status,401);
   const completion = {...details,otpId:firstStep.body.otpId,otpCode:delivered};
   const wrong = await newcomer.call('/api/auth/register','POST',{...completion,otpCode:'invalid'});
   assert.equal(wrong.body.code,'OTP_INVALID');
   assert.equal((await newcomer.call('/api/account')).status,401);
   const verified = await newcomer.call('/api/auth/register','POST',completion);
   assert.equal(verified.status,200);
   assert.deepEqual(verified.body,{registered:true,redirect:'/workspace/'});
   assert.ok(verified.headers.get('set-cookie'));
   assert.notEqual(sessions.at(-1),anonymousSession);
   assert.equal((await query('SELECT id FROM sessions WHERE id=?',[anonymousSession])).length,0);
   const profile = await newcomer.call('/api/account');
   assert.equal(profile.status,200);
   assert.equal(profile.body.user.email,signupEmail);
   const visitor = await client();
   await visitor.call('/api/bootstrap');
   const duplicate = await visitor.call('/api/auth/register','POST',completion);
   assert.equal(duplicate.body.registered,undefined);
   assert.equal(duplicate.body.redirect,undefined);
   assert.equal((await visitor.call('/api/account')).status,401);
 } finally {
   nodemailer.createTransport = originalTransport;
   const [created] = await query('SELECT id FROM users WHERE email=?',[signupEmail]);
   if (created) ids.push(created.id);
   await query('DELETE FROM rate_limits WHERE id=?',[digest('register:'+signupEmail)]);
 }
 }finally{for(const [k,v] of Object.entries(oldMail)){if(v===undefined)delete process.env[k];else process.env[k]=v;}}
 const {createAppCode,consumeAppCode,checkAppProof}=await import('../lib/app-access.js');
 const [mainSession]=await query('SELECT id FROM sessions WHERE user_id=?',[ids[0]]);const state=token();const code=await createAppCode(mainSession,state);
 assert.equal(await consumeAppCode(code,token()),null);const proof=await consumeAppCode(code,state);assert.ok(proof);assert.equal(await checkAppProof(proof),true);assert.equal(await consumeAppCode(code,state),null);
 const expiredCode=await createAppCode(mainSession,state);await query('UPDATE app_access SET expires_at=DATE_SUB(UTC_TIMESTAMP(),INTERVAL 1 SECOND) WHERE id=?',[digest(expiredCode)]);assert.equal(await consumeAppCode(expiredCode,state),null);
 assert.equal((await inject(app,{method:'GET',url:'/api/auth/app?state='+state})).statusCode,302);
 assert.equal((await a.call('/api/app-access/consume','POST',{code,state})).status,403);
 const verify=token();await query('INSERT INTO auth_tokens(id,user_id,kind,expires_at) VALUES (?,?,\'verify\',DATE_ADD(UTC_TIMESTAMP(),INTERVAL 1 HOUR))',[digest(verify),ids[2]]);
 assert.equal((await b.call('/api/auth/verify','POST',{token:verify,password:'wrong'})).status,400);
 const activated=await b.call('/api/auth/verify','POST',{token:verify,password:pass});
 assert.equal(activated.status,200);assert.ok(activated.body.registered);
 assert.equal((await b.call('/api/account')).body.user.id,ids[2]);
 await b.call('/api/bootstrap');
 assert.equal((await b.call('/api/auth/verify','POST',{token:verify,password:pass})).status,400);
 const expired=token(),reset=token();await query('INSERT INTO auth_tokens(id,user_id,kind,expires_at) VALUES (?,?,\'reset\',DATE_SUB(UTC_TIMESTAMP(),INTERVAL 1 MINUTE))',[digest(expired),ids[0]]);await query('INSERT INTO auth_tokens(id,user_id,kind,expires_at) VALUES (?,?,\'reset\',DATE_ADD(UTC_TIMESTAMP(),INTERVAL 30 MINUTE))',[digest(reset),ids[0]]);
 assert.equal((await b.call('/api/auth/reset','POST',{token:expired,password:pass+'new'})).status,400);
 assert.equal((await b.call('/api/auth/reset','POST',{token:reset,password:pass+'new'})).status,200);await b.call('/api/bootstrap');
 assert.equal((await a.call('/api/account')).status,401);assert.equal(await checkAppProof(proof),false);
 assert.equal((await b.call('/api/auth/reset','POST',{token:reset,password:pass+'new'})).status,400);
 await a.call('/api/bootstrap');assert.equal((await a.call('/api/auth/login','POST',{email:addresses[0],password:pass})).status,401);
 assert.equal((await a.call('/api/auth/login','POST',{email:addresses[0],password:pass+'new'})).status,200);await a.call('/api/bootstrap');
 assert.equal((await a.call('/api/account/password','POST',{currentPassword:pass+'new',password:pass+'changed'})).status,200);
 assert.equal((await a.call('/api/account')).status,401);
 assert.equal((await b.call('/api/auth/register','POST',{email:'blocked@example.invalid'})).status,503);
 assert.match((await a.call('/api/health')).headers.get('content-security-policy'),/frame-ancestors 'none'/);
 }finally{for(const id of ids){for(const table of ['email_otp','finding_context','report_imports','release_policies','release_checks'])await query('DELETE FROM '+table+' WHERE user_id=?',[id]);await query('DELETE FROM admin_members WHERE user_id=?',[id]);await query('DELETE FROM findings WHERE user_id=?',[id]);await query('DELETE FROM repositories WHERE user_id=?',[id]);await query('DELETE FROM sessions WHERE user_id=?',[id]);await query('DELETE FROM auth_tokens WHERE user_id=?',[id]);await query('DELETE FROM audit_events WHERE user_id=?',[id]);await query('DELETE FROM users WHERE id=?',[id]);}for(const id of sessions){await query('DELETE FROM admin_reauth WHERE session_id=?',[id]);await query('DELETE FROM app_access WHERE session_id=?',[id]);await query('DELETE FROM sessions WHERE id=?',[id]);}for(const address of addresses)await query('DELETE FROM rate_limits WHERE id=?',[digest('login:'+address)]);await pool.end();}
});
