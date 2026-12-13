'use strict';
const $=s=>document.querySelector(s),esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const API=location.hostname.endsWith('.risvex.io')?'https://risvex.io':'';
const AUTH='https://user.risvex.io';
const mode=document.body.dataset.page;let csrf='',account=null;
async function api(url,method='GET',data){window.dispatchEvent(new CustomEvent('risvex:busy',{detail:true}));try{const r=await (window.risvexOtpFetch||fetch)(API+url,{method,credentials:'include',signal:AbortSignal.timeout(30000),headers:{'Content-Type':'application/json',...(method==='GET'?{}:{'X-CSRF-Token':csrf})},...(data?{body:JSON.stringify(data)}:{})});const body=await r.json();if(!r.ok)throw Object.assign(new Error(body.error||'Request failed.'),{status:r.status});return body;}finally{window.dispatchEvent(new CustomEvent('risvex:busy',{detail:false}));}}

function message(text,error=false){const el=$('#message');if(el){el.textContent=text;el.classList.toggle('error',error);}}
function draftRead(id){try{return JSON.parse(localStorage.getItem('risvex.preview.'+id)||'{}');}catch{return {};}}
function download(name,data){const url=URL.createObjectURL(new Blob([JSON.stringify(data,null,2)],{type:'application/json'})),a=document.createElement('a');a.href=url;a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);}
async function bootstrap(){const b=await api('/api/bootstrap');csrf=b.csrf;return b;}
function showRegistrationSuccess(destination) {
  const dialog = document.createElement('dialog');
  if (typeof dialog.showModal !== 'function') {
    message('Account registered. Opening your workspace…');
    location.replace(destination);
    return;
  }
  dialog.className = 'registration-success';
  dialog.setAttribute('aria-labelledby', 'registration-title');
  dialog.setAttribute('aria-describedby', 'registration-status');
  dialog.innerHTML = '<img src="/assets/risvex-mark.png" width="40" height="40" alt="">'
    + '<h2 id="registration-title">Account registered</h2>'
    + '<p id="registration-status">Your email is verified and you’re signed in. Opening your workspace…</p>'
    + '<a class="btn">Open workspace now</a>';
  const link = dialog.querySelector('a');
  link.href = destination;
  document.body.append(dialog);
  const timer = window.setTimeout(() => location.replace(destination), 3500);
  const openWorkspace = event => {
    event.preventDefault();
    window.clearTimeout(timer);
    location.replace(destination);
  };
  link.addEventListener('click', openWorkspace);
  dialog.addEventListener('cancel', openWorkspace);
  dialog.showModal();
  link.focus();
}

async function initAuth(){let linkToken=new URLSearchParams(location.hash.slice(1)).get('token')||'';if(linkToken)history.replaceState(null,'',location.pathname);try{const b=await bootstrap();if(!b.emailConfigured&&['signup','forgot-password','resend-verification'].includes(mode)){$('#setup-notice').hidden=false;$('#setup-notice').textContent='Account email delivery is awaiting configuration. Registration and email recovery are unavailable until it is ready.';$('#account-form button[type=submit]').disabled=true;}}catch(e){message(e.message,true);$('#account-form button').disabled=true;}
$('#account-form')?.addEventListener('submit',async e=>{e.preventDefault();const form=e.target,data=Object.fromEntries(new FormData(form)),button=form.querySelector('button');if(data.confirmPassword!==undefined&&data.password!==data.confirmPassword)return message('Passwords do not match.',true);data.acceptTerms=form.elements.acceptTerms?.checked===true;if(['reset-password','verify-email'].includes(mode))data.token=linkToken;button.disabled=true;message('Working…');try{const endpoint={login:'login',signup:'register','forgot-password':'forgot','reset-password':'reset','verify-email':'verify','resend-verification':'resend'}[mode];const r=await api('/api/auth/'+endpoint,'POST',data);if (r.registered && r.redirect) {
  form.reset();
  linkToken = '';
  message('Account registered.');
  showRegistrationSuccess(r.redirect);
  return;
}
if(r.redirect){location.assign(r.redirect);return;}message(r.message);if(['reset-password','verify-email'].includes(mode))linkToken='';form.reset();}catch(err){message(err.message,true);}finally{button.disabled=false;}});}
const features=window.RISVEX_FEATURES||[];
function table(cols,rows){return '<div class="tablewrap"><table><thead><tr>'+cols.map(c=>'<th>'+esc(c)+'</th>').join('')+'</tr></thead><tbody>'+rows.map(row=>'<tr>'+row.map(v=>'<td>'+esc(v)+'</td>').join('')+'</tr>').join('')+'</tbody></table></div>';}
function hero(eyebrow,title,desc,badge='Interface preview'){return `<div class="hero-row"><div><div class="eyebrow">${esc(eyebrow)}</div><h1>${esc(title)}</h1><p>${esc(desc)}</p></div><span class="badge amber">${esc(badge)}</span></div>`;}
function banner(){return '';}
const slug=s=>s.toLowerCase().replace(/[^a-z0-9]+/g,'-').replace(/^-|-$/g,'');
const featurePath=f=>f.id===1?'/repositories/':f.id===3?'/findings/':f.id===4?'/dependency-matches/':f.id===5?'/risk/':f.id===12?'/release-checks/':'/workflows/'+slug(f.title)+'/';
const groupPath=g=>'/'+slug(groupNames[g]||g)+'/';
const groups=[...new Set(features.map(f=>f.group))];
const groupNames={'Security findings':'Security','Verification':'Verification','Release & evidence':'Releases','AI assistance':'Assistant','Cloud & cost':'Cloud','Workspace & operations':'Operations','Integrations':'Integrations'};
function featureCards(list){return list.map(f=>`<a href="${featurePath(f)}" class="panel featurecard"><h3>${esc(f.title)}</h3><p>${esc(f.description)}</p></a>`).join('');}
async function overview() {
  const content = $('#content');
  content.innerHTML = '<div class="hero-row"><div><h1>Workspace overview</h1></div></div><div id="workspace-summary" aria-busy="true"><p role="status">Loading workspace…</p></div>';
  if (!account) return;
  const root = $('#workspace-summary');
  try {
    const summary = await api('/api/account/overview');
    if (!root.isConnected) return;
    const metrics = [
      ['Saved repositories', summary.counts.repositories, '/repositories/'],
      ['Open or in review', summary.counts.openFindings, '/findings/'],
      ['Release checks', summary.counts.checks, '/release-checks/']
    ];
    root.innerHTML = `<div class="grid">${metrics.map(([label,count,href]) =>
      `<a class="panel featurecard" href="${href}"><div class="metric">${esc(count)}</div><div class="metric-label">${esc(label)}</div></a>`).join('')}</div>
      <div class="grid two"><section class="panel"><h2>Recent report imports</h2>
      ${summary.imports.length ? table(['Repository','Scanner','Imported (UTC)'],summary.imports.map(r =>
        [r.repository_url.replace('https://github.com/',''),r.scanner,r.created_at])) : '<p>Your imported scanner reports will appear here.</p>'}
      <p class="footnote">${esc(summary.counts.imports)} reports imported</p><a class="text-link" href="/findings/">Import a report →</a></section>
      <section class="panel"><h2>Recent release decisions</h2>
      ${summary.checks.length ? table(['Repository','Decision','Checked (UTC)'],summary.checks.map(r =>
        [r.repository_url.replace('https://github.com/',''),r.decision.toUpperCase(),r.created_at])) : '<p>Choose a policy and a commit to record your first release decision.</p>'}
      <a class="text-link" href="/release-checks/">Review release checks →</a></section></div>`;
  } catch (error) {
    if (!root.isConnected) return;
    root.innerHTML = '<p role="status"></p><button class="secondary">Retry</button>';
    root.querySelector('p').textContent = error.message;
    root.querySelector('button').onclick = overview;
  } finally { if (root.isConnected) root.setAttribute('aria-busy','false'); }
}
function areaView(index){const group=groups[index];if(!group)return overview();$('#content').innerHTML=hero('WORKSPACE',groupNames[group]||group,'Choose the next part of your workflow.','Workspace tools')+`<div class="grid two">${featureCards(features.filter(f=>f.group===group))}</div>`;}
function renderField(spec,i,value){const [label,type,choices]=spec.split('|');const key='field'+i;let input;if(type==='select')input=`<select name="${key}">${choices.split(',').map(c=>`<option ${value===c?'selected':''}>${esc(c)}</option>`).join('')}</select>`;else if(type==='textarea')input=`<textarea name="${key}" maxlength="4000" placeholder="Draft only. Do not enter secrets.">${esc(value||'')}</textarea>`;else input=`<input type="${type}" name="${key}" ${type==='number'?'min="0" step="any"':''} maxlength="300" value="${esc(value||'')}">`;return `<label>${esc(label)}${input}</label>`;}
function moduleView(f){const saved=draftRead(f.id);$('#content').innerHTML=hero(groupNames[f.group]||f.group,f.title,f.description,'Not connected')+banner()+`<div class="tabs"><a href="${featurePath(f)}" class="active">Configuration & evidence</a><a href="${groupPath(f.group)}">Back to ${esc(groupNames[f.group]||f.group)}</a>${f.id===17?'<a href="/repositories/">My saved repositories</a>':''}</div><div class="grid two"><section class="panel"><div class="section-line"><h2>${f.id===5?'Risk formula explorer':'Configuration draft'}</h2><span class="badge">Browser only</span></div><form id="feature-form">${f.fields.map((v,i)=>renderField(v,i,saved['field'+i])).join('')}<div class="toolbar"><button type="submit">Save draft</button><button type="button" id="export-draft" class="secondary">Export draft</button><button type="button" id="clear-draft" class="secondary">Clear</button></div><div id="message" class="message" role="status"></div></form><small>Saved locally on this device. No service connection is created.</small></section><section><div class="panel"><h2>Workflow</h2><div class="steps">${f.steps.map((s,i)=>`<span class="step">${i+1}. ${esc(s)}</span>`).join('')}</div><div class="empty">${f.id===5?'<div id="risk-preview">Change the inputs to explore an illustrative formula.</div>':'Connect a service to view results here. Execution is not yet available.'}</div></div><div class="panel"><div class="section-line"><h3>Results</h3><span class="badge amber">Example structure</span></div>${table(f.columns,f.rows)}</div></section></div>`;
const form=$('#feature-form'),data=()=>Object.fromEntries(new FormData(form));form.onsubmit=e=>{e.preventDefault();try{localStorage.setItem('risvex.preview.'+f.id,JSON.stringify(data()));message('Draft saved in this browser. No backend action was run.');}catch{message('Browser storage is unavailable. Use Export draft.',true);}};$('#export-draft').onclick=()=>download('risvex-feature-'+f.id+'-draft.json',{feature:f.title,featureId:f.id,status:'frontend-draft-not-executed',configuration:data()});$('#clear-draft').onclick=()=>{localStorage.removeItem('risvex.preview.'+f.id);moduleView(f);};if(f.id===5){const score=()=>{const d=data(),severity={Critical:50,High:35,Medium:20,Low:5}[d.field0],changed=d.field1==='Yes'?15:0,reach=d.field2==='Reachable'?15:0,kev=d.field3==='Listed'?15:0,epss=Number(d.field4||0);if(epss<0||epss>1){$('#risk-preview').textContent='EPSS must be between 0 and 1.';return;}const total=Math.min(100,severity+changed+reach+kev+epss*5);$('#risk-preview').textContent=`Illustrative score: ${total.toFixed(1)} / 100. Severity ${severity} + changed ${changed} + reachability ${reach} + KEV ${kev} + EPSS ${(epss*5).toFixed(1)}. Unknown inputs need evidence; this is not a release decision or a validated ranker.`;};form.oninput=score;score();}}
async function accountView(){if(!account){$('#content').innerHTML=hero('ACCOUNT & SECURITY','Your private workspace','Sign in to manage your profile, repository references and account security.')+`<section class="panel"><h2>Ready when you are</h2><p>Account data requires a verified email and an authenticated session.</p><div class="toolbar"><a class="btn" href="https://user.risvex.io/login/">Sign in</a><a class="btn secondary" href="https://user.risvex.io/signup/">Create account</a></div></section>`;return;}
const {user,events,sessions}=account;$('#content').innerHTML=hero('ACCOUNT & SECURITY','Hello, '+user.name,'Manage your profile and sign-in security.','Authenticated')+`<div class="grid two"><section class="panel"><h2>Profile</h2><form id="profile-form"><label>Full name<input name="name" required minlength="2" maxlength="100" value="${esc(user.name)}"></label><label>Organization<input name="organization" maxlength="120" value="${esc(user.organization)}"></label><label>Verified email<input value="${esc(user.email)}" disabled></label><button>Save profile</button></form></section><section class="panel"><h2>Account security</h2><p>${sessions.length} active session(s). Sessions expire after 30 minutes of inactivity or 8 hours.</p><button id="revoke" class="secondary">Sign out other sessions</button><form id="password-form"><label>Current password<input type="password" name="currentPassword" autocomplete="current-password" required maxlength="128"></label><label>New password<input type="password" name="password" autocomplete="new-password" required minlength="15" maxlength="128"></label><label>Confirm new password<input type="password" name="confirmPassword" autocomplete="new-password" required minlength="15" maxlength="128"></label><button>Change password & sign out</button></form></section></div><div id="message" class="message" role="status"></div><section class="panel"><h2>Repositories</h2><a class="text-link" href="/repositories/">Manage repositories and GitHub access →</a></section><section class="panel"><h2>Recent account activity</h2>${table(['Event','Time (UTC)'],events.map(e=>[e.action,e.created_at]))}</section>`;
async function action(url,data,method='POST',reload=true){try{const r=await api(url,method,data);if(reload){account=await api('/api/account');await accountView();}message(r.message||'Saved.');return true;}catch(e){message(e.message,true);return false;}}
$('#profile-form').onsubmit=e=>{e.preventDefault();action('/api/account/profile',Object.fromEntries(new FormData(e.target)));};$('#revoke').onclick=()=>action('/api/account/revoke-sessions',{});$('#password-form').onsubmit=async e=>{e.preventDefault();const d=Object.fromEntries(new FormData(e.target));if(d.password!==d.confirmPassword)return message('Passwords do not match.',true);if(await action('/api/account/password',d,'POST',false))location.assign(AUTH+'/login/');};}
async function dependencyMatchesView() {
  const content = $('#content');
  content.innerHTML = '<div class="hero-row"><div><h1>Dependency matches</h1><p>Compare Trivy and OSV observations of the same dependency advisory.</p></div></div>' +
    '<section class="panel" id="dependency-matches" aria-busy="true"><p role="status">Loading matches…</p></section>';
  const panel = $('#dependency-matches');
  if (!account) {
    panel.innerHTML = '<p><a href="https://user.risvex.io/login/">Sign in</a> to compare your imported reports.</p>';
    panel.setAttribute('aria-busy','false');
    return;
  }
  try {
    const {groups} = await api('/api/account/dependency-matches');
    if (!panel.isConnected) return;
    panel.innerHTML = '<div class="section-line"><h2>Matching observations</h2><a href="/findings/" class="text-link">Import reports →</a></div>' +
      '<p>Matches require the same repository, full commit, npm lockfile, package version and CVE or GHSA ID. Each scanner keeps its own severity and review status.</p>';
    if (!groups.length) {
      panel.insertAdjacentHTML('beforeend','<p class="empty">No matching report pairs yet. Import both reports for one commit. For reports imported before this release, upload the original JSON again.</p>');
      return;
    }
    panel.insertAdjacentHTML('beforeend','<label>Repository<select id="match-repository"><option value="">All repositories</option></select></label><div id="match-rows"></div><button type="button" class="secondary" id="more-matches" hidden>Show more matches</button>');
    const select = panel.querySelector('select');
    for (const url of new Set(groups.map(group => group.repository))) {
      select.add(new Option(url.replace('https://github.com/', ''), url));
    }
    const more = panel.querySelector('#more-matches');
    let limit = 20;
    function render() {
      const selected = groups.filter(group => !select.value || select.value === group.repository);
      const rows = selected.slice(0, limit).map(group =>
        `<article><h3>${esc(group.advisory)} · ${esc(group.package)} ${esc(group.version)}</h3>
        <p>${esc(group.repository.replace('https://github.com/',''))} · ${esc(group.file)}<br><code>${esc(group.commit)}</code></p>
        ${table(['Scanner','Severity','Review status'],group.observations.map(row=>[row.scanner==='osv'?'OSV':'Trivy',row.severity,row.status]))}</article>`);
      panel.querySelector('#match-rows').innerHTML = rows.join('');
      more.hidden = selected.length <= limit;
    }
    select.onchange = () => { limit = 20; render(); };
    more.onclick = () => { limit += 20; render(); };
    render();
  } catch (error) {
    if (!panel.isConnected) return;
    panel.innerHTML = '<p role="alert"></p><button type="button" class="secondary">Try again</button>';
    panel.querySelector('p').textContent = error.message;
    panel.querySelector('button').onclick = dependencyMatchesView;
  } finally {
    if (panel.isConnected) panel.setAttribute('aria-busy','false');
  }
}

function scannerLabel(row) {
  const name = {semgrep:'Semgrep',trivy:'Trivy',osv:'OSV',gitleaks:'Gitleaks'}[row.scanner] || row.scanner;
  return row.scanner_version ? name+' '+row.scanner_version : name;
}

function describeCoverage(row) {
  if (!row) return ['Missing','No report for this commit'];
  if (row.outcome==='failed') return ['Failed','The scanner did not complete'];
  if (row.scanner_errors>0 || row.ignored_count>0 || row.outcome==='incomplete')
    return ['Incomplete',row.scanner_errors+' scanner errors · '+row.ignored_count+' unsupported results'];
  if (row.outcome==='empty' && row.finding_count===0) return ['Imported','No findings in this report'];
  if (row.outcome==='findings' && row.finding_count>0)
    return ['Imported',row.finding_count===1?'1 distinct finding':row.finding_count+' distinct findings'];
  return ['Unknown','Coverage details unavailable'];
}

function configureReports(form) {
  const names = {semgrep:'Semgrep',trivy:'Trivy vulnerabilities',gitleaks:'Gitleaks secrets',osv:'OSV dependencies'};
  const container = form.querySelector('#report-entries'), add = form.querySelector('#add-report');
  const entries = () => [...container.children];
  function refresh() {
    const chosen = entries().map(row=>row.querySelector('[name=scanner]').value);
    add.hidden = chosen.length===4;
    form.elements.commit.pattern = chosen.length>1 ? '([a-fA-F0-9]{40}|[a-fA-F0-9]{64})' : '[a-fA-F0-9]{7,64}';
    form.elements.commit.title = chosen.length>1 ? 'Use a full commit SHA for multiple scanners' : '7 to 64 hexadecimal characters';
    for (const [index,row] of entries().entries()) {
      const selector = row.querySelector('[name=scanner]');
      for (const option of selector.options) option.disabled = option.value!==selector.value && chosen.includes(option.value);
      const failed = row.querySelector('[name=status]').value==='failed';
      const file = row.querySelector('[type=file]');
      file.required = !failed;
      file.disabled = file.parentElement.hidden = failed;
      if (failed) file.value='';
      row.querySelector('[name=sourceRoot]').parentElement.hidden = failed || selector.value!=='osv';
      row.querySelector('legend').textContent = 'Report '+(index+1);
      row.querySelector('button').hidden = chosen.length===1;
    }
  }
  function insert() {
    const row = document.createElement('fieldset');
    row.className='scanner-entry';
    row.innerHTML=`<legend></legend>
      <div class="grid two">
        <label>Scanner<select name="scanner">${Object.entries(names).map(([key,name])=>`<option value="${key}">${name}</option>`).join('')}</select></label>
        <label>Run outcome<select name="status"><option value="completed">Completed with JSON</option><option value="failed">Failed without a report</option></select></label>
        <label>JSON report<input type="file" accept=".json,application/json"></label>
        <label>Scanner version (optional)<input name="scannerVersion" maxlength="64" placeholder="e.g. 1.23.0" autocomplete="off"></label>
      </div>
      <label>OSV checkout root for absolute paths<input name="sourceRoot" maxlength="500" placeholder="/home/me/project"></label>
      <button type="button" class="secondary">Remove report</button>`;
    const selector = row.querySelector('[name=scanner]');
    selector.value=Object.keys(names).find(key=>!entries().some(other=>other.querySelector('[name=scanner]').value===key));
    selector.onchange=()=>{
      row.querySelector('[type=file]').value='';
      row.querySelector('[name=scannerVersion]').value='';
      row.querySelector('[name=sourceRoot]').value='';
      refresh();
    };
    row.querySelector('[name=status]').onchange=refresh;
    row.querySelector('button').onclick=()=>{row.remove();refresh();add.focus();};
    container.append(row);
    refresh();
    if(entries().length>1)selector.focus();
  }
  insert();
  add.onclick=insert;
  return async () => {
    const payload = {repository:form.elements.repository.value,commit:form.elements.commit.value};
    // Capture one consistent selection before starting asynchronous file reads.
    const files = entries().map(row=>{
      const scanner = row.querySelector('[name=scanner]').value;
      const status = row.querySelector('[name=status]').value;
      const scannerVersion = row.querySelector('[name=scannerVersion]').value.trim();
      const entry = {scanner,status,scannerVersion};
      if (scanner==='osv' && status==='completed') entry.sourceRoot=row.querySelector('[name=sourceRoot]').value;
      return {entry,file:row.querySelector('[type=file]').files[0]};
    });
    if(files.reduce((n,x)=>n+(x.file?.size||0),0)>900000)throw Error('Choose reports totaling no more than 900 KB.');
    for (const {entry,file} of files) {
      if (entry.status==='failed') continue;
      if(!file)throw Error('Choose a JSON file for '+names[entry.scanner]+'.');
      try{entry.report=JSON.parse(await file.text());}
      catch{throw Error('Check the JSON file for '+names[entry.scanner]+'.');}
    }
    const reports=files.map(x=>x.entry);
    return reports.length===1 ? {...payload,...reports[0]} : {...payload,reports};
  };
}

async function findingsView(){
 const selectedId=new URLSearchParams(location.search).get('repo');
 const selected=selectedId && account?.repositories.find(row=>row.id===selectedId);
 if(selectedId && account && !selected){
   $('#content').innerHTML='<h1>Findings</h1><p>This repository is unavailable in your workspace.</p><a class="text-link" href="/findings/">See all findings</a>';
   return;
 }
 const parameters=cursor=>{
   const params=new URLSearchParams();
   if(selectedId)params.set('repositoryId',selectedId);
   if(cursor)params.set('before',cursor);
   return params.size?'?'+params.toString():'';
 };
 $('#content').innerHTML=hero('SECURITY','Findings','Review scanner results for a specific repository and commit.','Report import')+`<section class="panel">
 <div class="section-line"><h2>Import results</h2><button class="secondary" id="sample-report" title="Download an example for the first scanner">Download example</button></div>
 <p>Choose a report for each scanner that ran. If a run failed, record the failure so your next release check can account for it.</p>
 <details><summary>Supported reports and privacy</summary><p>Use Semgrep JSON, Trivy vulnerabilities, OSV lockfile or SBOM results, or Gitleaks JSON. Review report messages for sensitive content before upload. RISVEX discards Gitleaks secret and match fields, code snippets and raw report files. Versions are supplied by you or read from the report.</p></details>
 <form id="import-form"><div class="grid two"><label>Repository URL<input type="url" name="repository" placeholder="https://github.com/team/project" required maxlength="300"></label><label>Commit SHA<input name="commit" pattern="[a-fA-F0-9]{7,64}" minlength="7" maxlength="64" required placeholder="Commit that was scanned"></label></div><div id="report-entries"></div>
 <p class="import-note">Use a full commit SHA for multiple scanners and release checks. Up to 500 findings and 900 KB combined. Exact duplicates are skipped.</p>
 <div class="toolbar"><button type="button" id="add-report" class="secondary">Add scanner</button>
 <button id="import-submit" ${account?'':'disabled'}>Save results</button></div>${account?'':'<p><a class="text-link" href="https://user.risvex.io/login/">Sign in to import and save findings →</a></p>'}</form><div id="message" class="message" role="status"></div></section><section class="panel"><div class="section-line"><h2>Import history</h2><button type="button" id="refresh-imports" class="secondary">Refresh history</button></div><p>Reports supplied to this workspace. Import time is not scanner execution time. Earlier imports without provenance records are not listed.</p><div id="import-history" class="empty">Sign in to view report history.</div><button type="button" id="more-imports" class="secondary" hidden>Load older reports</button></section><section class="panel"><div class="section-line"><h2>Your findings</h2><a class="text-link" href="/dependency-matches/">Dependency matches →</a><button id="export-findings" class="secondary" disabled>Export JSON</button></div><div class="toolbar"><input id="finding-search" aria-label="Search findings" placeholder="Search rules, messages or paths"><select id="severity-filter" aria-label="Filter severity"><option value="">All severities</option>${['Critical','High','Medium','Low','Info','Unknown'].map(x=>'<option>'+x+'</option>').join('')}</select><select id="status-filter" aria-label="Filter review status"><option value="">All review states</option><option>Open</option><option>Reviewing</option><option>Dismissed</option></select></div><div id="finding-list" class="empty">${account?'Loading your findings…':'Sign in to view your saved findings.'}</div></section>`;
 const screen=$('#import-form');
 const readReports=configureReports(screen);
 if(selected){
   screen.elements.repository.value=selected.url;
   screen.elements.repository.readOnly=true;
   const scope=document.createElement('p');
   scope.textContent='Showing reports and findings imported for '+selected.url+' ';
   const clear=document.createElement('a');clear.href='/findings/';clear.textContent='Show all repositories';
   scope.append(clear);screen.closest('section').before(scope);
 }
 let importRows=[],nextCursor=null,historyBusy=false,historySequence=0;
 async function loadHistory(append=false){
   if(!account || !screen.isConnected || (historyBusy && append))return;
   const sequence=++historySequence;
   historyBusy=true;
   try{
     const result=await api('/api/account/imports'+parameters(append?nextCursor:null));
     if(!screen.isConnected || sequence!==historySequence)return;
     importRows=append?[...importRows,...result.imports]:result.imports;
     nextCursor=result.nextCursor;
     $('#import-history').innerHTML=importRows.length?`<div class="tablewrap"><table>
       <thead><tr><th>Scanner / repository</th><th>Commit</th><th>Coverage</th><th>Imported (UTC)</th><th>Evidence</th></tr></thead>
       <tbody>${importRows.map(x=>{
         const [state,note]=describeCoverage(x);
         return `<tr><td>${esc(scannerLabel(x))}<br><small>${esc(x.repository_url)}</small></td>
           <td><code>${esc(x.commit_sha)}</code></td><td>${esc(state)}<br><small>${esc(note)}</small></td>
           <td>${esc(x.created_at)}</td><td><details><summary>Details</summary>
           ${x.batch_id?'<p>Import group<br><code>'+esc(x.batch_id)+'</code></p>':''}
           ${x.report_digest?'<p>Parsed JSON SHA-256<br><code>'+esc(x.report_digest)+'</code></p>':'No file supplied'}
           </details></td></tr>`;
       }).join('')}</tbody></table></div>`:'No imports yet.';
     $('#more-imports').hidden=!nextCursor;
   }catch(e){if(screen.isConnected && sequence===historySequence)message(e.message,true);}
   finally{if(sequence===historySequence)historyBusy=false;}
 }
 $('#refresh-imports').onclick=()=>loadHistory();$('#more-imports').onclick=()=>loadHistory(true);if(account)loadHistory();
 const sample={results:[{check_id:'example.sql-review',path:'src/example.py',start:{line:12,col:1},end:{line:12,col:30},extra:{severity:'WARNING',message:'Illustrative finding for testing the import workflow.'}}],errors:[]};$('#sample-report').onclick=()=>download('risvex-'+$('#import-form select[name=scanner]').value+'-example.json',({semgrep:sample,osv:{results:[{source:{path:'package-lock.json',type:'lockfile'},packages:[{package:{name:'example-package',version:'1.0.0',ecosystem:'npm'},vulnerabilities:[{id:'EXAMPLE-001'}],groups:[{ids:['EXAMPLE-001'],max_severity:'7.5'}]}]}]},trivy:{Results:[{Target:'package-lock.json',Vulnerabilities:[{VulnerabilityID:'EXAMPLE-001',PkgName:'example-package',InstalledVersion:'1.0.0',Severity:'HIGH'}]}]},gitleaks:[{RuleID:'example-token',File:'src/config.js',StartLine:5,StartColumn:1}]}[$('#import-form select[name=scanner]').value]));
 let rows=[];const render=()=>{if(!screen.isConnected)return;const term=$('#finding-search').value.toLowerCase(),severity=$('#severity-filter').value,state=$('#status-filter').value;const filtered=rows.filter(r=>(!severity||r.severity===severity)&&(!state||r.status===state)&&(r.rule_id+' '+r.file_path+' '+r.message).toLowerCase().includes(term));$('#finding-list').className=filtered.length?'':'empty';$('#finding-list').innerHTML=filtered.length?`<div class="tablewrap"><table><thead><tr><th>Finding</th><th>Location</th><th>Severity</th><th>Review state</th></tr></thead><tbody>${filtered.map(r=>`<tr><td><div class="finding-title">${esc(r.rule_id)}</div><details><summary>Details</summary><div class="finding-detail">${esc(r.message)}</div><small>${esc(r.repository_url)}<br>Commit ${esc(r.commit_sha)}</small></details></td><td>${esc(r.file_path)}${r.line_number?':'+r.line_number:''}</td><td><span class="badge ${['Critical','High'].includes(r.severity)?'amber':''}">${esc(r.severity)}</span></td><td><select data-finding="${esc(r.id)}" aria-label="Review state for ${esc(r.rule_id)}">${['Open','Reviewing','Dismissed'].map(x=>`<option ${r.status===x?'selected':''}>${x}</option>`).join('')}</select></td></tr>`).join('')}</tbody></table></div><p class="import-note">Review states are human triage decisions, not evidence of a verified fix.</p>`:'No findings match this view.';document.querySelectorAll('[data-finding]').forEach(el=>el.onchange=async()=>{el.disabled=true;try{await api('/api/account/findings/'+el.dataset.finding+'/status','POST',{status:el.value});rows.find(r=>r.id===el.dataset.finding).status=el.value;message('Review state saved.');}catch(e){message(e.message,true);}finally{render();}});};
 async function load(){const result=await api('/api/account/findings'+parameters());if(!screen.isConnected)return;rows=result.findings;$('#export-findings').disabled=!rows.length;$('#export-findings').onclick=()=>download('risvex-findings.json',{exportedAt:new Date().toISOString(),source:'Imported scanner reports; not a verification certificate',findings:rows});render();}
 for(const id of ['finding-search','severity-filter','status-filter'])$('#'+id).oninput=render;
 screen.onsubmit=async e=>{
   e.preventDefault();
   const button=$('#import-submit');
   if(button.disabled)return;
   button.disabled=true;
   try{
     const request=await readReports();
     if(!screen.isConnected)return;
     const r=await api('/api/account/findings/import','POST',request);
     if(!screen.isConnected)return;
     message(r.message);
     try{await Promise.all([load(),loadHistory()]);}
     catch{if(screen.isConnected)message(r.message+' Refresh the page to see the latest findings.',true);}
   }catch(err){if(screen.isConnected)message(err.message,true);}
   finally{if(button.isConnected)button.disabled=false;}
 };
 if(account)try{await load();}catch(e){message(e.message,true);if($('#finding-list'))$('#finding-list').textContent='Could not load findings. Please retry.';}
}
function verdictCoverage(snapshot) {
  const imports = new Map(snapshot.imports.map(row => [row.scanner,row]));
  const rows = snapshot.policy.requiredScanners.map(scanner => {
    const report = imports.get(scanner);
    return [report ? scannerLabel(report) : scanner,...describeCoverage(report)];
  });
  return '<h3>Required scanner coverage</h3>'+table(['Scanner','Evidence','Details'],rows)+
    '<p>Fix verification: no isolated build, test or rescan is recorded in this policy check.</p>';
}

async function releasesView(){
 $('#content').innerHTML=hero('RELEASES','Release checks','Evaluate imported findings against a saved policy for one exact commit.','Policy evaluation')+`<div class="grid two"><section class="panel"><h2>Save a policy</h2><p>Each save creates an immutable version. Dismissed findings always require review.</p><form id="policy-form"><label>Policy name<input name="name" required maxlength="100" placeholder="Release baseline"></label><label>Block at or above<select name="blockAt"><option>Critical</option><option>High</option><option>Medium</option><option>Low</option><option>Info</option></select></label><label>Require review at or above<select name="flagAt"><option>High</option><option>Critical</option><option>Medium</option><option>Low</option><option>Info</option></select></label><label>Missing or incomplete evidence<select name="missingEvidence"><option value="flag">Require review</option><option value="block">Block</option></select></label><fieldset><legend>Required scanner reports</legend>${['semgrep','trivy','gitleaks','osv'].map(s=>`<label><input type="checkbox" name="requiredScanners" value="${s}" ${s==='osv'?'':'checked'}> ${esc(s)}</label>`).join('')}</fieldset><button ${account?'':'disabled'}>Save policy version</button></form></section><section class="panel"><h2>Check a release</h2><p>Import reports on the Findings page first, using the full commit SHA. A report from another commit does not count.</p><form id="release-form"><label>Policy version<select name="policyId" id="policy-choice" required><option value="">Save a policy first</option></select></label><label>Repository URL<input type="url" name="repository" required maxlength="300" placeholder="https://github.com/team/project"></label><label>Full commit SHA<input name="commit" required pattern="([a-fA-F0-9]{40}|[a-fA-F0-9]{64})" maxlength="64" placeholder="40 or 64 hexadecimal characters"></label><button ${account?'':'disabled'}>Evaluate imported evidence</button></form><p class="import-note">This evaluates supplied reports. It does not run scanners, build code, or verify a fix.</p><a class="text-link" href="/findings/">Import scanner reports →</a></section></div><div id="message" class="message" role="status"></div><section class="panel" id="release-result" hidden></section><section class="panel"><h2>Decision history</h2><div id="release-history" class="empty">${account?'Loading…':'Sign in to view saved checks.'}</div></section>`;
 if(!account)return;
 async function load(){const [p,h]=await Promise.all([api('/api/account/release-policies'),api('/api/account/release-checks')]);if(!$('#policy-choice'))return;$('#policy-choice').innerHTML=p.policies.length?p.policies.map(x=>`<option value="${esc(x.id)}">${esc(x.name)} · ${esc(x.id.slice(0,8))}</option>`).join(''):'<option value="">Save a policy first</option>';$('#release-history').innerHTML=h.checks.length?`<div class="tablewrap"><table><thead><tr><th>Repository / commit</th><th>Decision</th><th>Time (UTC)</th><th>Evidence</th></tr></thead><tbody>${h.checks.map(x=>`<tr><td>${esc(x.repository_url)}<br><small>${esc(x.commit_sha)}</small></td><td>${esc(x.decision.toUpperCase())}</td><td>${esc(x.created_at)}</td><td><button class="secondary" data-check="${esc(x.id)}">View report</button></td></tr>`).join('')}</tbody></table></div>`:'No saved release checks yet.';document.querySelectorAll('[data-check]').forEach(b=>b.onclick=async()=>{try{show(await api('/api/account/release-checks/'+b.dataset.check));}catch(e){message(e.message,true);}});}
 function show({snapshot:s,digest}){const result=$('#release-result');if(!result)return;result.hidden=false;result.innerHTML=`<div class="section-line"><h2>${esc(s.decision.toUpperCase())}</h2><span class="badge">Saved evidence</span></div><p>${esc(s.repository)}<br><small>Commit ${esc(s.commit)}</small></p><h3>Why this verdict?</h3><ul>${s.reasons.map(x=>'<li>'+esc(x)+'</li>').join('')}</ul>${verdictCoverage(s)}${table(['Severity','Active findings'],Object.entries(s.counts))}<h3>Evidence boundaries</h3><ul>${s.limitations.map(x=>'<li>'+esc(x)+'</li>').join('')}</ul><p class="import-note">Policy: ${esc(s.policy.name)} · ${esc(s.policy.id)}<br>SHA-256: <span style="overflow-wrap:anywhere">${esc(digest)}</span></p><div class="toolbar"><button id="release-json" class="secondary">Download JSON</button><button id="release-html" class="secondary">Download report</button><button id="release-github" class="secondary">Publish summary to GitHub</button><a id="published-check" class="text-link" hidden>View GitHub check</a></div>`;
 const publish = $('#release-github');
 publish.onclick = async () => {
   publish.disabled = true;
   try {
     const published = await api('/api/account/github/release-checks/'+s.id+'/publish','POST',{});
     if (!publish.isConnected) return;
     const link = $('#published-check');
     link.href = published.url;
     link.hidden = false;
     publish.hidden = true;
     message('Release summary published to GitHub.');
   } catch (error) {
     if (publish.isConnected) { publish.disabled = false; message(error.message,true); }
   }
 };
 $('#release-json').onclick=async()=>{try{const r=await fetch(API+'/api/account/release-checks/'+s.id+'/export',{credentials:'include'});if(!r.ok)throw Error('Could not download evidence. Sign in and retry.');saveBlob('risvex-release-'+s.id+'.json',await r.blob());}catch(e){message(e.message,true);}};
 $('#release-html').onclick=()=>{const html=`<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>RISVEX release evidence</title><style>body{font:16px/1.6 system-ui;max-width:960px;margin:48px auto;padding:24px;color:#172033}h1{font-size:36px}table{width:100%;border-collapse:collapse}td,th{border-bottom:1px solid #ccd4df;padding:10px;text-align:left}small,code,td{overflow-wrap:anywhere}@media print{body{margin:0}}</style><h1>RISVEX · Release evidence</h1><h2>${esc(s.decision.toUpperCase())}</h2><p>${esc(s.repository)}<br>Commit: ${esc(s.commit)}<br>Created: ${esc(s.createdAt)}<br>Policy: ${esc(s.policy.name)} (${esc(s.policy.id)})</p><h2>Why this verdict?</h2><ul>${s.reasons.map(x=>'<li>'+esc(x)+'</li>').join('')}</ul>${verdictCoverage(s)}<h2>Policy</h2><p>Block: ${esc(s.policy.blockAt)} or higher. Review: ${esc(s.policy.flagAt)} or higher. Missing evidence: ${esc(s.policy.missingEvidence)}. Required reports: ${esc(s.policy.requiredScanners.join(', '))}.</p><h2>Scanner imports</h2>${table(['Scanner','Outcome','Details','Imported (UTC)','Parsed JSON SHA-256'],s.imports.map(x=>[scannerLabel(x),...describeCoverage(x),x.created_at,x.report_digest||'No file']))}<h2>Findings</h2>${table(['Rule','Path','Severity','Review state'],s.findings.map(x=>[x.rule_id,x.file_path,x.severity,x.status]))}<h2>Limitations</h2><ul>${s.limitations.map(x=>'<li>'+esc(x)+'</li>').join('')}</ul><p>SHA-256 of the separately downloaded JSON bytes: <code>${esc(digest)}</code>. This is not a signature.</p></html>`;saveBlob('risvex-release-'+s.id+'.html',new Blob([html],{type:'text/html'}));};result.scrollIntoView({behavior:'smooth',block:'start'});}
 function saveBlob(name,blob){const url=URL.createObjectURL(blob),a=document.createElement('a');a.href=url;a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);}
 $('#policy-form').onsubmit=async e=>{e.preventDefault();const button=e.target.querySelector('button');button.disabled=true;try{const form=new FormData(e.target);await api('/api/account/release-policies','POST',{...Object.fromEntries(form),requiredScanners:form.getAll('requiredScanners')});await load();message('Policy version saved.');}catch(e){message(e.message,true);}finally{button.disabled=false;}};
 $('#release-form').onsubmit=async e=>{e.preventDefault();const button=e.target.querySelector('button');button.disabled=true;try{const r=await api('/api/account/release-checks','POST',Object.fromEntries(new FormData(e.target)));show(r);await load();message('Release check saved.');}catch(e){message(e.message,true);}finally{button.disabled=false;}};
 try{await load();}catch(e){message(e.message,true);}
}

async function riskView(){
 $('#content').innerHTML=hero('SECURITY','Risk priorities','Review finding priorities with explicit evidence and uncertainty.','Baseline model')+`<section class="panel"><p>Severity contributes up to 50 points; changed code, reachability and KEV add up to 15 each; EPSS adds up to 5. Unknown context produces a range. These are priority points, not probabilities.</p><p>Context is supplied by you. Automatic code analysis and external intelligence feeds are not connected.</p><div class="toolbar"><label>Sort order<select id="risk-order"><option value="risk">Conservative risk priority</option><option value="severity">Severity baseline</option></select></label><label>Repository<select id="risk-repo"><option value="">All repositories</option></select></label><label>Search<input id="risk-search" placeholder="Rule, path or commit"></label><button class="secondary" id="risk-export" disabled>Export priorities</button></div><div id="risk-list" class="empty">${account?'Loading findings…':'Sign in to view your findings.'}</div></section><div id="message" class="message" role="status"></div><section id="risk-editor" class="panel" hidden></section>`;
 if(!account)return;let result,rows=[];
 const current=()=>Boolean($('#risk-list'));
 function render(){if(!current()||!result)return;const term=$('#risk-search').value.toLowerCase(),repo=$('#risk-repo').value,order=$('#risk-order').value;let sorted=order==='severity'?result.severityOrder.map(id=>rows.find(r=>r.id===id)):rows;sorted=sorted.filter(x=>(!repo||x.repository_url===repo)&&(x.rule_id+' '+x.file_path+' '+x.commit_sha).toLowerCase().includes(term));$('#risk-list').innerHTML=sorted.length?`<div class="tablewrap"><table><thead><tr><th>Finding</th><th>Severity</th><th>Priority points</th><th>Missing context</th><th>Review</th></tr></thead><tbody>${sorted.map(x=>`<tr><td><strong>${esc(x.rule_id)}</strong><br><small>${esc(x.file_path)}<br>${esc(x.commit_sha.slice(0,12))}</small></td><td>${esc(x.severity)}</td><td>${x.risk.lower===x.risk.upper?x.risk.lower:x.risk.lower+'–'+x.risk.upper} / 100</td><td>${esc(x.risk.missing.join(', ')||'None')}<br><small>${esc(x.status)}</small></td><td><button class="secondary" data-risk="${esc(x.id)}">Review context</button></td></tr>`).join('')}</tbody></table></div>`:'No findings match. Import scanner reports on the Findings page first.';document.querySelectorAll('[data-risk]').forEach(b=>b.onclick=()=>edit(rows.find(x=>x.id===b.dataset.risk)));}
 async function load(){const r=await api('/api/account/risk');if(!current())return;result=r;rows=r.findings;const selected=$('#risk-repo').value;$('#risk-repo').innerHTML='<option value="">All repositories</option>'+[...new Set(rows.map(x=>x.repository_url))].map(x=>`<option value="${esc(x)}">${esc(x)}</option>`).join('');$('#risk-repo').value=selected;$('#risk-export').disabled=!rows.length;$('#risk-export').onclick=()=>download('risvex-risk-priorities.json',{exportedAt:new Date().toISOString(),...result});render();}
 function edit(row){const box=$('#risk-editor'),c=row.context;box.hidden=false;box.innerHTML=`<h2>${esc(row.rule_id)}</h2><p>${esc(row.repository_url)}<br>Commit ${esc(row.commit_sha)}</p>${table(['Component','Known points','Unknown'],row.risk.components.map(x=>[x.name,x.unknown?'—':Math.round(x.value*100)/100,x.unknown?'Yes':'No']))}<form id="risk-form"><div class="grid two">${[['changed','In changed code'],['reachable','Reachable'],['kev','Listed in KEV']].map(([key,label])=>`<label>${label}<select name="${key}">${['unknown','yes','no'].map(v=>`<option value="${v}" ${c[key]===v?'selected':''}>${v[0].toUpperCase()+v.slice(1)}</option>`).join('')}</select></label>`).join('')}<label>EPSS (0–1; leave blank if unknown)<input type="number" name="epss" min="0" max="1" step="any" value="${esc(c.epss??'')}"></label></div><label>Evidence note<textarea name="note" maxlength="2000" placeholder="Describe the source, observation date and evidence. Do not enter secrets.">${esc(c.note)}</textarea></label><p class="import-note">This context applies only to this finding and commit. Last saved: ${esc(row.updated_at||'Never')} (UTC). Other-window changes are checked before saving.</p><button>Save context</button><button type="button" id="risk-close" class="secondary">Close</button><div id="risk-message" role="status" class="message"></div></form>`;$('#risk-close').onclick=()=>{box.hidden=true;};$('#risk-form').onsubmit=async e=>{e.preventDefault();const data=Object.fromEntries(new FormData(e.target)),button=e.target.querySelector('button');button.disabled=true;try{await api('/api/account/findings/'+row.id+'/context','POST',{...data,epss:data.epss===''?null:Number(data.epss),version:row.version});await load();if(current()){edit(rows.find(x=>x.id===row.id));$('#risk-message').textContent='Context saved and priorities recalculated.';}}catch(e){if($('#risk-message'))$('#risk-message').textContent=e.message;}finally{button.disabled=false;}};box.scrollIntoView({behavior:'smooth',block:'start'});}
 for(const id of ['risk-order','risk-repo','risk-search'])$('#'+id).oninput=render;
 try{await load();}catch(e){message(e.message,true);if(current())$('#risk-list').textContent='Could not load priorities. Reload to try again.';}
}

function route(){const path=location.pathname.replace(/\/?$/,'/'),f=features.find(f=>featurePath(f)===path),area=groups.findIndex(g=>groupPath(g)===path);$('#breadcrumb').textContent=(path==='/workflows/github-app-pull-requests/'?'Repositories':path==='/workflows/fingerprints-deduplication/'?'Dependency matches':f?.title)||(path==='/settings/'?'Account & security':area>=0?(groupNames[groups[area]]||groups[area]):'Overview');document.title=$('#breadcrumb').textContent+' | RISVEX';document.querySelectorAll('.navitem').forEach(a=>a.classList.toggle('active',a.pathname===path));if([1,17].includes(f?.id)||path==='/workflows/github-app-pull-requests/')repositoriesView();else if(f?.id===3)findingsView();else if(f?.id===4||path==='/workflows/fingerprints-deduplication/')dependencyMatchesView();else if(f?.id===5)riskView();else if([12,15,42].includes(f?.id))releasesView();else if(f)moduleView(f);else if(path==='/settings/')accountView();else if(area>=0)areaView(area);else if(path==='/')overview();else $('#content').innerHTML=hero('WORKSPACE','Page not found','Choose a destination from the navigation.','404');$('.sidebar').classList.remove('open');$('#menu-toggle').setAttribute('aria-expanded','false');window.scrollTo(0,0);}
async function initWorkspace(){$('#feature-nav').innerHTML='<div class="navgroup">Work areas</div>'+groups.map((g,i)=>`<a class="navitem" href="${groupPath(g)}">${esc(groupNames[g]||g)}</a>`).join('');$('#nav-search').oninput=e=>{const term=e.target.value.trim().toLowerCase();if(!term)return route();$('#content').innerHTML=hero('SEARCH','Find your next step','Tools matching your search.','Workspace')+`<div class="grid two">${featureCards(features.filter(f=>(f.title+' '+f.description+' '+f.group).toLowerCase().includes(term)))||'<p>No matches. Try another search.</p>'}</div>`;};$('#menu-toggle').onclick=()=>{const open=$('.sidebar').classList.toggle('open');$('#menu-toggle').setAttribute('aria-expanded',String(open));};window.addEventListener('popstate',route);document.addEventListener('click',e=>{const a=e.target.closest('a');if(!a||e.ctrlKey||e.metaKey||e.shiftKey||e.altKey||e.button!==0||a.origin!==location.origin||a.target||a.hasAttribute('download')||a.hash)return;e.preventDefault();history.pushState(null,'',a.pathname+a.search);$('#nav-search').value='';route();});route();try{await bootstrap();account=await api('/api/account');$('#identity').textContent=account.user.name;if(account.administrator&&!$('#admin-link')){const link=document.createElement('a');link.id='admin-link';link.className='navitem';link.href='https://risvex.io/admin/';link.textContent='Administration';$('#feature-nav').after(link);}$('#signin-link').hidden=true;$('#logout').hidden=false;$('#logout').onclick=async()=>{try{await api('/api/auth/logout','POST',{});location.assign(AUTH+'/login/');}catch(e){alert(e.message);}};route();}catch(e){if(e.status===401&&mode==='workspace'){location.replace(AUTH+'/login/');return;}$('#identity').textContent='Account service unavailable';}}
if(['workspace','preview'].includes(mode))initWorkspace();else initAuth();

if(mode==='workspace'){const check=async()=>{if(document.visibilityState==='hidden')return;try{await api('/api/account');}catch(e){if(e.status===401)location.replace(AUTH+'/login/');}};window.addEventListener('pageshow',e=>{if(e.persisted)check();});document.addEventListener('visibilitychange',check);setInterval(check,60000);}
