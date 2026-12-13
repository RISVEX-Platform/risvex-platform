import {prepareReports,evidenceColumns,evidenceSource} from './report-evidence.js';
import {createHash,randomUUID} from 'node:crypto';
import {query,transaction} from './database.js';
import {dependencyIdentity,dependencyGroups} from './dependency-matches.js';
import {repository} from './security.js';
const fail=(message,status=400)=>Object.assign(new Error(message),{status});
const str=(v,max,label)=>{if(typeof v!=='string'||!v.trim()||v.length>max||/[\x00-\x08\x0b\x0c\x0e-\x1f]/.test(v))throw fail('Invalid '+label+'.');return v.trim();};
const hash=v=>createHash('sha256').update(JSON.stringify(v)).digest('hex');
export function normalizeReport(body){
 const scanner=body.scanner??'semgrep';
 if(!['semgrep','trivy','gitleaks','osv'].includes(scanner))throw fail('Choose a supported scanner.');
 if(scanner!=='semgrep')return normalizeAdditional(body,scanner);

 const repo=repository(body.repository),commit=str(body.commit,64,'commit');if(!/^[a-f0-9]{7,64}$/i.test(commit))throw fail('Use a commit SHA of 7–64 hexadecimal characters.');
 const report=body.report;if(!report||typeof report!=='object'||!Array.isArray(report.results))throw fail('Upload a Semgrep JSON report containing a results array.');
 if(report.results.length>500)throw fail('Import at most 500 findings per report.');
 const severities={ERROR:'High',WARNING:'Medium',CRITICAL:'Critical',HIGH:'High',MEDIUM:'Medium',LOW:'Low',INFO:'Info',EXPERIMENT:'Info',INVENTORY:'Info'};
 const rows=report.results.map(r=>{if(!r||typeof r!=='object')throw fail('Invalid finding.');const rule=str(r.check_id,250,'rule ID'),file=str(r.path,500,'file path').replaceAll('\\','/').replace(/^\.\//,'');if(file.startsWith('/')||file.split('/').includes('..')||/^[A-Za-z]:/.test(file))throw fail('Use repository-relative file paths.');const line=r.start?.line,col=r.start?.col??1;if(!Number.isInteger(line)||line<1||line>1e8||!Number.isInteger(col)||col<1||col>1e7)throw fail('Invalid finding location.');const severity=Object.hasOwn(severities,r.extra?.severity)?severities[r.extra.severity]:null;if(!severity)throw fail('Unrecognized finding severity.');const message=str(r.extra?.message,2000,'finding message');
 // Conservative exact identity includes commit and position. It is NOT the research stable-fingerprint algorithm.
 return {fingerprint:hash(['semgrep',repo,commit.toLowerCase(),rule,file,line,col]),rule,file,line,col,severity,message};});
 const unique=[...new Map(rows.map(r=>[r.fingerprint,r])).values()];return {repository:repo,commit:commit.toLowerCase(),rows:unique,duplicates:rows.length-unique.length,errors:Array.isArray(report.errors)?report.errors.length:0};
}
function normalizeAdditional(body,scanner){
 const repo=repository(body.repository),commit=str(body.commit,64,'commit').toLowerCase();
 if(!/^[a-f0-9]{7,64}$/.test(commit))throw fail('Use a commit SHA of 7–64 hexadecimal characters.');
 const path=v=>{const file=str(v,500,'file path').replaceAll('\\','/').replace(/^\.\//,'');if(file.startsWith('/')||file.split('/').includes('..')||/^[A-Za-z]:/.test(file))throw fail('Use repository-relative file paths.');return file;};
 let rows=[],ignored=0;
 if(scanner==='osv'){
  const report=body.report;if(!report||!Array.isArray(report.results)||report.results.length>500)throw fail('Use OSV-Scanner JSON with at most 500 result sources.');
  const clean=v=>v.replaceAll('\\','/').replace(/\/$/,'');
  const root=typeof body.sourceRoot==='string'?clean(body.sourceRoot.trim()):'';
  if(root&&(root.length>500||root.split('/').includes('..')||!(/^(?:\/|[A-Za-z]:\/)/.test(root))))throw fail('Source root must be an absolute checkout path without parent segments.');
  let packageCount=0;
  for(const target of report.results){
   if(!target||!['lockfile','sbom'].includes(target.source?.type)||!Array.isArray(target.packages))throw fail('OSV import supports lockfile and SBOM sources with a packages array.');
   let raw=str(target.source.path,1000,'source path').replaceAll('\\','/');
   if(raw.startsWith('/')||/^[A-Za-z]:/.test(raw)){if(!root||!raw.startsWith(root+'/'))throw fail('Enter the checkout root used by OSV so absolute paths can become repository-relative.');raw=raw.slice(root.length+1);}
   const file=path(raw);
   for(const item of target.packages){
    if(++packageCount>2000)throw fail('Import at most 2,000 packages per report.');
    if(!item||!item.package||(item.vulnerabilities!=null&&!Array.isArray(item.vulnerabilities))||(item.groups!=null&&!Array.isArray(item.groups)))throw fail('Invalid OSV package entry.');
    const pkg=str(item.package.name,200,'package'),version=str(item.package.version,120,'package version'),ecosystem=str(item.package.ecosystem,100,'ecosystem');
    const groups=item.groups||[];
    for(const group of groups)if(!group||!Array.isArray(group.ids)||group.ids.some(id=>typeof id!=='string'))throw fail('Invalid OSV vulnerability group.');
    for(const v of item.vulnerabilities||[]){
     if(rows.length>=500)throw fail('Import at most 500 findings per report.');
     if(!v||typeof v!=='object')throw fail('Invalid OSV advisory.');
     const id=str(v.id,240,'advisory ID'),rule='osv:'+id;
     const scores=groups.filter(g=>g.ids.includes(id)).map(g=>g.max_severity).filter(s=>typeof s==='string'&&/^(?:[0-9](?:\.\d+)?|10(?:\.0+)?)$/.test(s)).map(Number);
     const score=scores.length?Math.max(...scores):null,severity=score===null?'Unknown':score>=9?'Critical':score>=7?'High':score>=4?'Medium':score>0?'Low':'Info';
     // Keep advisory IDs separate; alias groups do not establish cross-scanner equivalence.
     const dependency=dependencyIdentity({repository:repo,commit,file,scanner,type:target.source.type,ecosystem,advisory:id,aliases:v.aliases,pkg,version});
     rows.push({dependency,fingerprint:hash([scanner,repo,commit,rule,file,ecosystem,pkg,version]),rule,file,line:0,col:0,severity,message:ecosystem+': '+pkg+' @ '+version+'. '+(score===null?'No supported numeric group severity supplied.':'OSV group severity score: '+score+'.')+' Advisory IDs are retained separately; no fix verification was performed.'});
    }
   }
  }
 }else if(scanner==='gitleaks'){

  if(!Array.isArray(body.report))throw fail('Gitleaks JSON must contain an array of findings.');
  if(body.report.length>500)throw fail('Import at most 500 findings per report.');
  rows=body.report.map(r=>{if(!r||typeof r!=='object')throw fail('Invalid Gitleaks finding.');
   const rule='gitleaks:'+str(r.RuleID,240,'rule ID'),file=path(r.File),line=r.StartLine,col=r.StartColumn??1;
   if(!Number.isInteger(line)||line<1||line>1e8||!Number.isInteger(col)||col<1||col>1e7)throw fail('Invalid finding location.');
   // Never persist Secret, Match, Description, author fields or raw report content.
   return {fingerprint:hash([scanner,repo,commit,rule,file,line,col]),rule,file,line,col,severity:'High',message:'Potential exposed secret. Review the source securely and rotate the credential if confirmed. Severity is the RISVEX default, not a Gitleaks rating.'};
  });
 }else{
  if(!body.report||!Array.isArray(body.report.Results)||body.report.Results.length>500)throw fail('Trivy JSON must contain a Results array with at most 500 targets.');
  for(const target of body.report.Results){
   if(!target||typeof target!=='object'||Array.isArray(target)||typeof target.Target!=='string'||!target.Target.trim()||
      ['Vulnerabilities','Misconfigurations','Secrets','Licenses','CustomResources'].some(key=>target[key]!=null&&!Array.isArray(target[key])))
     throw fail('Invalid Trivy target.');
   ignored+=['Misconfigurations','Secrets','Licenses','CustomResources'].reduce((n,k)=>n+(Array.isArray(target[k])?target[k].length:0),0);
   for(const v of target.Vulnerabilities||[]){
    if(rows.length>=500)throw fail('Import at most 500 findings per report.');
    if(!v||typeof v!=='object')throw fail('Invalid Trivy vulnerability.');
    const rule='trivy:'+str(v.VulnerabilityID,240,'vulnerability ID'),file=path(target.Target),pkg=str(v.PkgName,200,'package'),version=str(v.InstalledVersion,120,'installed version');
    const levels={CRITICAL:'Critical',HIGH:'High',MEDIUM:'Medium',LOW:'Low',UNKNOWN:'Unknown'};
    if(typeof v.Severity!=='string'||!Object.hasOwn(levels,v.Severity))throw fail('Unrecognized vulnerability severity.');
    const severity=levels[v.Severity];
    const fixed=v.FixedVersion?str(v.FixedVersion,300,'fixed version'):'';
    const dependency=dependencyIdentity({repository:repo,commit,file,scanner,type:target.Type,advisory:rule.slice(6),pkg,version});
    rows.push({dependency,fingerprint:hash([scanner,repo,commit,rule,file,pkg,version]),rule,file,line:0,col:0,severity,message:pkg+' @ '+version+(fixed?'. Scanner lists fixed version(s): '+fixed:'. No fixed version supplied by scanner.')});
   }
  }
 }
 const byFingerprint=new Map();
 for(const row of rows){const previous=byFingerprint.get(row.fingerprint);byFingerprint.set(row.fingerprint,{...row,dependency:row.dependency??previous?.dependency});}
 const unique=[...byFingerprint.values()];return {repository:repo,commit,rows:unique,duplicates:rows.length-unique.length,errors:0,ignored};
}
async function repositoryScope(req) {
 const id = req.query.repositoryId;
 if (id === undefined) return null;
 if (typeof id !== 'string' || !/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(id))
   throw fail('Choose a saved repository.');
 const [saved] = await query('SELECT url FROM repositories WHERE user_id=? AND id=?', [req.user.id, id]);
 if (!saved) throw fail('That repository is unavailable in this workspace.', 404);
 return saved.url;
}
export function findingRoutes(app,throttle){
 app.get('/api/account/imports',async(req,res)=>{
 const cursor=req.query.before;
 if(cursor!==undefined&&(typeof cursor!=='string'||!/^\d{1,15}$/.test(cursor)||Number(cursor)<1))throw fail('Invalid history cursor.');
 const repo=await repositoryScope(req);
 const filters=['r.user_id=?'], values=[req.user.id];
 if(repo){filters.push('r.repository_url=?');values.push(repo);}
 if(cursor){filters.push('r.id<?');values.push(cursor);}
 const rows=await query(`SELECT r.repository_url,r.commit_sha,${evidenceColumns}
    FROM ${evidenceSource} WHERE ${filters.join(' AND ')} ORDER BY r.id DESC LIMIT 101`,values);
 const more=rows.length>100,imports=rows.slice(0,100);
 res.json({imports,nextCursor:more?String(imports[imports.length-1].id):null});
 });

 app.get('/api/account/dependency-matches',async(req,res)=>{
   const repo=await repositoryScope(req);
   const filters=repo?' AND f.repository_url=?':'';
   const rows=await query(`SELECT f.id,f.repository_url,f.commit_sha,f.file_path,f.status,f.severity,
     a.alias_digest,o.group_digest,o.scanner,o.advisory,o.package_name,o.installed_version
     FROM findings f JOIN dependency_observations o ON o.finding_id=f.id
     LEFT JOIN dependency_aliases a ON a.finding_id=f.id
     WHERE f.user_id=?`+filters+' ORDER BY f.repository_url,f.commit_sha,f.file_path,o.advisory,o.package_name,o.installed_version,o.scanner,f.id',
     repo?[req.user.id,repo]:[req.user.id]);
   res.json({groups:dependencyGroups(rows)});
 });

 app.get('/api/account/findings',async(req,res)=>{
   const repo=await repositoryScope(req);
   const findings=await query('SELECT id,repository_url,commit_sha,rule_id,file_path,line_number,column_number,severity,message,status,created_at FROM findings WHERE user_id=?'+(repo?' AND repository_url=?':'')+' ORDER BY created_at DESC,id LIMIT 1000',repo?[req.user.id,repo]:[req.user.id]);
   res.json({findings});
 });
 app.post('/api/account/findings/import',async(req,res)=>{
   const owner = req.user.id;
   await throttle('import:'+owner,20);
   const reports = prepareReports(req.body,normalizeReport);
   const batchId = randomUUID();
   let inserted=0;
   await transaction(async q=>{
     await q('SELECT id FROM users WHERE id=? FOR UPDATE',[owner]);
     const [imports]=await q('SELECT COUNT(*) AS n FROM report_imports WHERE user_id=?',[owner]);
     if(Number(imports.n)+reports.length>2000)throw fail('The workspace limit is 2,000 report imports.');
     const [count]=await q('SELECT COUNT(*) AS n FROM findings WHERE user_id=?',[owner]);
     for(const report of reports){
       for(const row of report.rows){
         const [existing]=await q('SELECT id FROM findings WHERE user_id=? AND fingerprint=?',[req.user.id,row.fingerprint]);
         const findingId=existing?.id??randomUUID();
         if(!existing){
           if(Number(count.n)+inserted>=1000)throw fail('This workspace has reached its 1,000 finding limit.');
           await q('INSERT INTO findings(id,user_id,fingerprint,repository_url,commit_sha,rule_id,file_path,line_number,column_number,severity,message) VALUES(?,?,?,?,?,?,?,?,?,?,?)',
             [findingId,req.user.id,row.fingerprint,report.repository,report.commit,row.rule,row.file,row.line,row.col,row.severity,row.message]);
           inserted++;
         }
         if(row.dependency){
           const d=row.dependency;
           await q(`INSERT INTO dependency_observations(finding_id,group_digest,scanner,advisory,package_name,installed_version)
             VALUES(?,?,?,?,?,?) ON DUPLICATE KEY UPDATE finding_id=VALUES(finding_id)`,
             [findingId,d.digest,d.scanner,d.advisory,d.pkg,d.version]);
           if(d.scanner==='osv'){
             if(d.aliasDigest){
               await q('INSERT INTO dependency_aliases(finding_id,alias_digest) VALUES(?,?) ON DUPLICATE KEY UPDATE alias_digest=VALUES(alias_digest)',[findingId,d.aliasDigest]);
             }else{
               await q('DELETE FROM dependency_aliases WHERE finding_id=?',[findingId]);
             }
           }
         }
       }
       const record = await q(`INSERT INTO report_imports
         (user_id,repository_url,commit_sha,scanner,scanner_errors,ignored_count,report_digest)
         VALUES(?,?,?,?,?,?,?)`,[owner,report.repository,report.commit,report.scanner,
         report.errors,report.ignored,report.reportDigest]);
       await q(`INSERT INTO report_provenance(import_id,batch_id,scanner_version,outcome,finding_count)
         VALUES(?,?,?,?,?)`,[record.insertId,batchId,report.scannerVersion,report.outcome,
         report.outcome==='failed'?null:report.rows.length]);
     }
     await q('INSERT INTO audit_events(user_id,action) VALUES(?,?)',[owner,'findings.imported']);
   });
   const duplicates=reports.reduce((n,r)=>n+r.rows.length+r.duplicates,0)-inserted;
   const scannerErrors=reports.reduce((n,r)=>n+r.errors,0);
   const ignoredCategories=reports.reduce((n,r)=>n+r.ignored,0);
   const outcomes=reports.map(r=>({scanner:r.scanner,outcome:r.outcome,scannerVersion:r.scannerVersion,
     findingCount:r.outcome==='failed'?null:r.rows.length}));
   const review=outcomes.filter(r=>!['empty','findings'].includes(r.outcome))
     .map(r=>r.scanner+' ('+r.outcome+')');
   const message=`Saved ${reports.length} scanner result(s). ${inserted} new findings. ${duplicates} exact duplicates skipped.`+
     (review.length?' Review coverage for '+review.join(', ')+'.':'');
   res.json({inserted,duplicates,scannerErrors,ignoredCategories,batchId,outcomes,message});
 });
 app.post('/api/account/findings/:id/status',async(req,res)=>{if(!['Open','Reviewing','Dismissed'].includes(req.body.status))throw fail('Invalid review status.');await transaction(async q=>{const r=await q('UPDATE findings SET status=? WHERE id=? AND user_id=?',[req.body.status,req.params.id,req.user.id]);if(!r.affectedRows)throw fail('Finding not found.',404);await q('INSERT INTO audit_events(user_id,action) VALUES(?,?)',[req.user.id,'finding.status_'+req.body.status.toLowerCase()]);});res.json({message:'Review status updated. This is not fix verification.'});});
}
