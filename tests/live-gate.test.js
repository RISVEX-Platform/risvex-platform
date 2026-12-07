import test from 'node:test';import assert from 'node:assert/strict';import {randomUUID} from 'node:crypto';
test('live PHP gate accepts a valid handoff and rejects revoked sessions',{skip:process.env.RISVEX_LIVE_GATE_TEST!=='1'},async()=>{
 const {query,pool}=await import('../lib/database.js');const {hashPassword,token,digest}=await import('../lib/security.js');const id=randomUUID(),address='gate-'+id+'@example.invalid',password='Disposable test '+randomUUID();const jars=new Map();let csrf='';let sessionIds=[];
 async function request(url,method='GET',body,form=false){const host=new URL(url).host,jar=jars.get(host)||new Map();const headers={...(jar.size?{Cookie:[...jar].map(([k,v])=>k+'='+v).join('; ')}:{}),...(method==='POST'?{'Content-Type':form?'application/x-www-form-urlencoded':'application/json',Origin:form?'https://risvex.io':'https://user.risvex.io',...(!form?{'X-CSRF-Token':csrf}:{})}:{})};const r=await fetch(url,{method,headers,redirect:'manual',signal:AbortSignal.timeout(25000),...(body?{body:form?new URLSearchParams(body).toString():JSON.stringify(body)}:{})});for(const value of r.headers.getSetCookie()){const first=value.split(';')[0],eq=first.indexOf('=');jar.set(first.slice(0,eq),first.slice(eq+1));}jars.set(host,jar);return {status:r.status,location:r.headers.get('location'),text:await r.text()};}
 try{
 await query('INSERT INTO users(id,email,name,password_hash,verified) VALUES(?,?,?,?,TRUE)',[id,address,'Disposable gate test',await hashPassword(password)]);
 // The previous production worker can be restarting during Hostinger builds.
 // Retry only the initial read, before handoff, and still fail if it stays unavailable.
 let r;
 for(let attempt=0;attempt<8;attempt++){
   r=await request('https://risvex.io/api/bootstrap?release-check='+randomUUID());
   if(![502,503,504].includes(r.status)||attempt===7)break;
   await new Promise(resolve=>setTimeout(resolve,2500));
 }
 assert.equal(r.status,200,'The live authentication service must be ready');csrf=JSON.parse(r.text).csrf;
 if(JSON.parse(r.text).emailCodesEnabled){
   // Only the disposable gate account is used. Its short-lived session exercises the live PHP handoff when login requires mailbox proof.
   const raw=token();await query('INSERT INTO sessions(id,user_id,csrf,expires_at,last_seen) VALUES(?,?,?,DATE_ADD(UTC_TIMESTAMP(),INTERVAL 2 MINUTE),UTC_TIMESTAMP())',[digest(raw),id,token()]);
   jars.set('risvex.io',new Map([['__Host-risvex',raw]]));
 }else{
   r=await request('https://risvex.io/api/auth/login','POST',{email:address,password});assert.equal(r.status,200,'Live account login must succeed');
 }
 r=await request('https://risvex.io/api/bootstrap');csrf=JSON.parse(r.text).csrf;sessionIds=(await query('SELECT id FROM sessions WHERE user_id=?',[id])).map(s=>s.id);
 r=await request('https://app.risvex.io/');assert.equal(r.status,302);assert.ok(r.location.startsWith('https://risvex.io/api/auth/app?state='));
 const auth=await request(r.location);assert.equal(auth.status,200);const code=auth.text.match(/name="code" value="([a-f0-9]{64})"/)?.[1],state=auth.text.match(/name="state" value="([a-f0-9]{64})"/)?.[1];assert.ok(code&&state,'Handoff form must be returned');
 r=await request('https://app.risvex.io/','POST',{code,state:'0'.repeat(64)},true);assert.equal(r.status,403);
 r=await request('https://app.risvex.io/','POST',{code,state},true);assert.equal(r.status,303,'PHP must exchange the code successfully');
 r=await request('https://app.risvex.io/');assert.equal(r.status,200);assert.ok(r.text.includes('data-page="workspace"'),'Authorized request serves the dashboard');
 r=await request('https://app.risvex.io/findings/');assert.equal(r.status,200,'Named workspace route is served through the gate');assert.ok(r.text.includes('data-page="workspace"'));

 r=await request('https://app.risvex.io/release-checks/');assert.equal(r.status,200,'Release checks route is protected and available');
 r=await request('https://app.risvex.io/','POST',{code,state},true);assert.equal(r.status,403,'The handoff cannot be replayed');
 r=await request('https://app.risvex.io/dashboard.html');assert.notEqual(r.status,200,'Private dashboard file is not directly accessible');
 r=await request('https://risvex.io/api/auth/logout','POST',{});assert.equal(r.status,200);
 r=await request('https://app.risvex.io/');assert.equal(r.status,302,'Logout invalidates the PHP gate proof');
 }finally{for(const sid of sessionIds)await query('DELETE FROM app_access WHERE session_id=?',[sid]);await query('DELETE a FROM app_access a JOIN sessions s ON a.session_id=s.id WHERE s.user_id=?',[id]);await query('DELETE FROM sessions WHERE user_id=?',[id]);await query('DELETE FROM audit_events WHERE user_id=?',[id]);await query('DELETE FROM users WHERE id=?',[id]);await pool.end();}
});
