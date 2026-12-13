import {coverageIssue,evidenceColumns,evidenceSource} from './report-evidence.js';
import {createHash,randomUUID} from 'node:crypto';
import {query,transaction} from './database.js';
import {scoreRisk} from './risk.js';
import {repository} from './security.js';
const fail=(s,status=400)=>Object.assign(new Error(s),{status});
const ranks={Critical:5,High:4,Medium:3,Low:2,Info:1};
export function validatePolicy(b){
 if(!b||typeof b!=='object')throw fail('Enter a policy.');
 const name=typeof b.name==='string'?b.name.trim():'';
 if(!name||name.length>100)throw fail('Use a policy name of 1–100 characters.');
 if(!Object.hasOwn(ranks,b.blockAt)||!Object.hasOwn(ranks,b.flagAt)||ranks[b.flagAt]>ranks[b.blockAt])throw fail('The review threshold must be at or below the blocking threshold.');
 if(!['flag','block'].includes(b.missingEvidence))throw fail('Missing evidence must flag or block.');
 if(!Array.isArray(b.requiredScanners)||!b.requiredScanners.length||b.requiredScanners.length>4||b.requiredScanners.some(x=>!['semgrep','trivy','gitleaks','osv'].includes(x))||new Set(b.requiredScanners).size!==b.requiredScanners.length)throw fail('Choose at least one distinct supported scanner.');
 return {name,blockAt:b.blockAt,flagAt:b.flagAt,missingEvidence:b.missingEvidence,requiredScanners:[...b.requiredScanners].sort()};
}
export function evaluateRelease(policy,findings,imports){
 let decision='allow';const reasons=[];const raise=(level,reason)=>{if(level==='block'||decision==='allow')decision=level;reasons.push(reason);};
 for(const scanner of policy.requiredScanners){
   const issue=coverageIssue(imports.find(r=>r.scanner===scanner));
   if(!issue)continue;
   const explanation={
     missing:`No ${scanner} report imported for this exact commit.`,
     failed:`The latest ${scanner} run failed. Upload a completed report for this commit.`,
     incomplete:`${scanner} report has errors or unsupported results. Coverage is incomplete.`,
     unknown:`${scanner} coverage is unknown. Re-import the report with coverage details.`
   };
   raise(policy.missingEvidence,explanation[issue]);
 }
 const counts={Critical:0,High:0,Medium:0,Low:0,Info:0,Unknown:0};let dismissed=0;
 for(const f of findings){if(f.status==='Dismissed'){dismissed++;continue;}const severity=Object.hasOwn(ranks,f.severity)?f.severity:'Unknown';counts[severity]++;}
 for(const [severity,n] of Object.entries(counts)){if(!n)continue;if(severity==='Unknown')raise(policy.missingEvidence,`${n} active finding(s) have unknown severity.`);else if(ranks[severity]>=ranks[policy.blockAt])raise('block',`${n} active ${severity} finding(s) meet the blocking threshold.`);else if(ranks[severity]>=ranks[policy.flagAt])raise('flag',`${n} active ${severity} finding(s) need review.`);}
 if(dismissed)raise('flag',`${dismissed} dismissed finding(s) require human review; dismissal does not verify a fix.`);
 if(!reasons.length)reasons.push('Imported evidence meets this policy. This is not a verification of scanner execution or release safety.');
 return {decision,reasons,counts,dismissed};
}
export const evidenceDigest=s=>createHash('sha256').update(s).digest('hex');
export function releaseRoutes(app,throttle){
 app.get('/api/account/release-policies',async(req,res)=>res.json({policies:(await query('SELECT id,configuration,created_at FROM release_policies WHERE user_id=? ORDER BY created_at DESC,id',[req.user.id])).map(r=>({id:r.id,...JSON.parse(r.configuration),created_at:r.created_at}))}));
 app.post('/api/account/release-policies',async(req,res)=>{await throttle('policy:'+req.user.id,20);const policy=validatePolicy(req.body),id=randomUUID();await transaction(async q=>{await q('SELECT id FROM users WHERE id=? FOR UPDATE',[req.user.id]);const [count]=await q('SELECT COUNT(*) AS n FROM release_policies WHERE user_id=?',[req.user.id]);if(count.n>=50)throw fail('The workspace limit is 50 saved policy versions.');await q('INSERT INTO release_policies(id,user_id,configuration) VALUES(?,?,?)',[id,req.user.id,JSON.stringify(policy)]);await q('INSERT INTO audit_events(user_id,action) VALUES(?,?)',[req.user.id,'release.policy_created']);});res.status(201).json({id,message:'Policy version saved.'});});
 app.get('/api/account/release-checks',async(req,res)=>res.json({checks:await query('SELECT id,repository_url,commit_sha,decision,created_at FROM release_checks WHERE user_id=? ORDER BY created_at DESC,id LIMIT 200',[req.user.id])}));
 app.post('/api/account/release-checks',async(req,res)=>{await throttle('release:'+req.user.id,30);const repo=repository(req.body.repository),commit=String(req.body.commit||'').toLowerCase(),policyId=String(req.body.policyId||'');if(!/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(commit))throw fail('Use the full 40- or 64-character commit SHA.');const id=randomUUID();let snapshot,digest;
 await transaction(async q=>{await q('SELECT id FROM users WHERE id=? FOR UPDATE',[req.user.id]);const [saved]=await q('SELECT configuration FROM release_policies WHERE id=? AND user_id=?',[policyId,req.user.id]);if(!saved)throw fail('Policy not found.',404);const [count]=await q('SELECT COUNT(*) AS n FROM release_checks WHERE user_id=?',[req.user.id]);if(count.n>=200)throw fail('The workspace limit is 200 release checks.');const policy=JSON.parse(saved.configuration);
 const findingRows=await q('SELECT f.id,f.rule_id,f.file_path,f.line_number,f.severity,f.status,f.message,c.configuration,c.version AS context_version,c.updated_at AS context_updated_at FROM findings f LEFT JOIN finding_context c ON c.finding_id=f.id AND c.user_id=f.user_id WHERE f.user_id=? AND f.repository_url=? AND f.commit_sha=? ORDER BY f.id',[req.user.id,repo,commit]);const findings=findingRows.map(({configuration,...f})=>{const context=configuration?JSON.parse(configuration):{};return {...f,riskContext:context,risk:scoreRisk(f,context)};});
 const all=await q(`SELECT ${evidenceColumns} FROM ${evidenceSource}
   WHERE r.user_id=? AND r.repository_url=? AND r.commit_sha=? ORDER BY r.id DESC`,[req.user.id,repo,commit]);const imports=[...new Map(all.slice().reverse().map(r=>[r.scanner,r])).values()];
 snapshot={schemaVersion:2,id,createdAt:new Date().toISOString(),repository:repo,commit,policy:{id:policyId,...policy},...evaluateRelease(policy,findings,imports),imports,findings,limitations:['User-imported reports: scanner execution and authenticity are not independently verified.','Risk context is owner-supplied. Priority scores are a heuristic and do not change the severity-based release policy.','No sandbox build, tests or rescan was executed by this check.','Allow means this saved policy was satisfied, not that the release is safe.','All retained findings for this commit are included, even after a later empty import.','SHA-256 detects changes to exported bytes; it is not a digital signature.']};const json=JSON.stringify(snapshot);digest=evidenceDigest(json);await q('INSERT INTO release_checks(id,user_id,repository_url,commit_sha,decision,snapshot,digest) VALUES(?,?,?,?,?,?,?)',[id,req.user.id,repo,commit,snapshot.decision,json,digest]);await q('INSERT INTO audit_events(user_id,action) VALUES(?,?)',[req.user.id,'release.evaluated_'+snapshot.decision]);});res.status(201).json({snapshot,digest});});
 app.get('/api/account/release-checks/:id',async(req,res)=>{const [r]=await query('SELECT snapshot,digest FROM release_checks WHERE id=? AND user_id=?',[req.params.id,req.user.id]);if(!r)throw fail('Release check not found.',404);res.json({snapshot:JSON.parse(r.snapshot),digest:r.digest});});
 app.get('/api/account/release-checks/:id/export',async(req,res)=>{const [r]=await query('SELECT snapshot,digest FROM release_checks WHERE id=? AND user_id=?',[req.params.id,req.user.id]);if(!r)throw fail('Release check not found.',404);res.set('Content-Disposition','attachment; filename="risvex-release-evidence.json"');res.set('X-Evidence-SHA256',r.digest);res.type('application/json').send(r.snapshot);});
}
