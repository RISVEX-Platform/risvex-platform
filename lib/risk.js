import {query,transaction} from './database.js';
const fail=(s,status=400)=>Object.assign(new Error(s),{status});
export const riskModel='baseline-v1';
const severityPoints={Critical:50,High:35,Medium:20,Low:5,Info:0};
export function validateRisk(body){
 if(!body||typeof body!=='object')throw fail('Enter risk context.');
 const context={};
 for(const key of ['changed','reachable','kev']){if(!['yes','no','unknown'].includes(body[key]))throw fail('Choose yes, no or unknown for '+key+'.');context[key]=body[key];}
 if(body.epss!==null&&(typeof body.epss!=='number'||!Number.isFinite(body.epss)||body.epss<0||body.epss>1))throw fail('EPSS must be a number from 0 to 1 or unknown.');
 context.epss=body.epss;
 context.note=typeof body.note==='string'?body.note.trim():'';
 if(context.note.length>2000||/[\x00-\x08\x0b\x0c\x0e-\x1f]/.test(context.note))throw fail('Use an evidence note of at most 2,000 characters.');
 if((['changed','reachable','kev'].some(k=>context[k]!=='unknown')||context.epss!==null)&&context.note.length<10)throw fail('Add an evidence note of at least 10 characters explaining the supplied context.');
 if(!Number.isSafeInteger(body.version)||body.version<0)throw fail('Reload the finding before saving context.');
 return {...context,version:body.version};
}
export function scoreRisk(f,context={}){
 const knownSeverity=Object.hasOwn(severityPoints,f.severity);
 const components=[{name:'Severity',value:knownSeverity?severityPoints[f.severity]:0,unknown:!knownSeverity,max:50}];
 for(const [key,name,weight] of [['changed','Changed code',15],['reachable','Reachability',15],['kev','KEV',15]])components.push({name,value:context[key]==='yes'?weight:0,unknown:!['yes','no'].includes(context[key]),max:weight});
 const knownEPSS=typeof context.epss==='number'&&Number.isFinite(context.epss)&&context.epss>=0&&context.epss<=1;
 components.push({name:'EPSS',value:knownEPSS?context.epss*5:0,unknown:!knownEPSS,max:5});
 const round=n=>Math.round(n*100)/100,lower=round(components.reduce((n,x)=>n+x.value,0)),upper=round(components.reduce((n,x)=>n+x.value+(x.unknown?x.max:0),0));
 return {model:riskModel,lower,upper,components,missing:components.filter(x=>x.unknown).map(x=>x.name)};
}
export function rankFindings(rows,order='risk'){
 return rows.slice().sort((a,b)=>{
  const dismissed=Number(a.status==='Dismissed')-Number(b.status==='Dismissed');if(dismissed)return dismissed;
  // Unknown severity is conservatively sorted with Critical in the severity baseline.
  const sev=(Object.hasOwn(severityPoints,b.severity)?severityPoints[b.severity]:50)-(Object.hasOwn(severityPoints,a.severity)?severityPoints[a.severity]:50);
  return (order==='severity'?sev:b.risk.upper-a.risk.upper||b.risk.lower-a.risk.lower||sev)||a.id.localeCompare(b.id);
 });
}
export function riskRoutes(app,throttle){
 app.get('/api/account/risk',async(req,res)=>{
  const rows=await query('SELECT f.id,f.repository_url,f.commit_sha,f.rule_id,f.file_path,f.severity,f.status,c.configuration,c.version,c.updated_at FROM findings f LEFT JOIN finding_context c ON c.finding_id=f.id AND c.user_id=f.user_id WHERE f.user_id=? ORDER BY f.id LIMIT 1000',[req.user.id]);
  const findings=rows.map(({configuration,version,updated_at,...f})=>{const context=configuration?JSON.parse(configuration):{changed:'unknown',reachable:'unknown',kev:'unknown',epss:null,note:''};return {...f,context,version:version||0,updated_at,risk:scoreRisk(f,context)};});
  res.json({model:riskModel,findings:rankFindings(findings),severityOrder:rankFindings(findings,'severity').map(x=>x.id),limitations:['Context is entered by the account owner; external feeds and code analysis are not connected.','Scores are heuristic priority points, not exploit probabilities or a validated learned ranker.','Unknown inputs produce a range. Sorting uses the upper bound first to avoid treating unknown as safe.','Dismissed findings are sorted last, not marked fixed. Release policies still require their review.']});
 });
 app.post('/api/account/findings/:id/context',async(req,res)=>{await throttle('risk:'+req.user.id,100);const input=validateRisk(req.body),{version,...context}=input;let nextVersion;
 await transaction(async q=>{const [finding]=await q('SELECT id FROM findings WHERE id=? AND user_id=? FOR UPDATE',[req.params.id,req.user.id]);if(!finding)throw fail('Finding not found.',404);const [current]=await q('SELECT version FROM finding_context WHERE finding_id=? AND user_id=?',[finding.id,req.user.id]);if((current?.version||0)!==version)throw fail('Context changed in another window. Reload before saving.',409);nextVersion=version+1;
 await q('INSERT INTO finding_context(finding_id,user_id,configuration,version) VALUES(?,?,?,?) ON DUPLICATE KEY UPDATE configuration=VALUES(configuration),version=VALUES(version),updated_at=UTC_TIMESTAMP()',[finding.id,req.user.id,JSON.stringify(context),nextVersion]);await q('INSERT INTO audit_events(user_id,action) VALUES(?,?)',[req.user.id,'finding.risk_context_updated']);});res.json({version:nextVersion,message:'Risk context saved.'});
 });
}
