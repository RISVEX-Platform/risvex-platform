import {ciReportReceiver} from './lib/ci-reports.js';
import {installAgentDiscovery} from './lib/agent-discovery.js';
import express from 'express';
import {workspaceGitHub} from './lib/workspace-github.js';
import {requireOtp,otpEnabled} from './lib/otp.js';
import {adminRoutes} from './lib/admin.js';
import {isAdmin,loadSettings,setting} from './lib/settings.js';
import {githubWebhook} from './lib/github.js';
import {createAppCode,consumeAppCode,checkAppProof} from './lib/app-access.js';
import {riskRoutes} from './lib/risk.js';
import {releaseRoutes} from './lib/releases.js';
import {findingRoutes} from './lib/findings.js';
import {allowedOrigin,accountOrigin,workspaceURL} from './lib/origins.js';
import {supportRoutes} from './lib/support.js';
import helmet from 'helmet';
import {rateLimit} from 'express-rate-limit';
import {randomUUID} from 'node:crypto';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {query,transaction,migrate} from './lib/database.js';
import {token,digest,email,password,hashPassword,checkPassword,repository} from './lib/security.js';
import {mailReady,sendMail,origin} from './lib/mail.js';
const app=express(),root=path.dirname(fileURLToPath(import.meta.url));
const secure=process.env.NODE_ENV!=='test';
const cookieName=secure?'__Host-risvex':'risvex-test';
let ready=false, starting;
const dummy=hashPassword(token());
app.disable('x-powered-by');
app.set('trust proxy',Number(process.env.TRUST_PROXY_HOPS||0));
app.use(helmet({contentSecurityPolicy:{directives:{defaultSrc:["'self'"],scriptSrc:["'self'"],styleSrc:["'self'","'unsafe-inline'"],imgSrc:["'self'","data:"],connectSrc:["'self'"],fontSrc:["'self'"],objectSrc:["'none'"],baseUri:["'none'"],frameAncestors:["'none'"],formAction:["'self'"],upgradeInsecureRequests:secure?[]:null}},referrerPolicy:{policy:'no-referrer'},hsts:secure?{maxAge:31536000,includeSubDomains:false}:false}));
app.use((req,res,next)=>{res.set('Permissions-Policy','camera=(), microphone=(), geolocation=()');next();});
installAgentDiscovery(app);
app.use('/api',(_req,res,next)=>{res.set('Cache-Control','no-store');res.set('X-Robots-Tag','noindex');next();});
app.use('/api',(req,res,next)=>{const incoming=req.get('origin');if(incoming){if(!allowedOrigin(incoming))return res.status(403).json({error:'Request origin rejected.'});res.set('Access-Control-Allow-Origin',incoming);res.set('Access-Control-Allow-Credentials','true');res.vary('Origin');}if(req.method==='OPTIONS'){res.set('Access-Control-Allow-Methods','GET, POST, DELETE, OPTIONS');res.set('Access-Control-Allow-Headers','Content-Type, X-CSRF-Token');return res.sendStatus(204);}next();});
app.use('/api',rateLimit({windowMs:60000,limit:1200,standardHeaders:'draft-8',legacyHeaders:false,validate:{trustProxy:false,xForwardedForHeader:false}}));
// A new worker may receive a request while its settings are still loading.
app.use('/api',async (_req,_res,next)=>{
  if (!ready && starting) {
    let timer;
    try {
      await Promise.race([starting,new Promise(resolve => { timer=setTimeout(resolve,5000); })]);
    } finally { clearTimeout(timer); }
  }
  next();
});
app.post('/api/integrations/github/ci',express.raw({type:'application/json',limit:'8kb',inflate:false}),ciReportReceiver());
app.post('/api/integrations/github/webhook',express.raw({type:'application/json',limit:'1mb'}),githubWebhook);
const normalJSON=express.json({limit:'32kb',strict:true}),reportJSON=express.json({limit:'1mb',strict:true});
app.use((req,res,next)=>(req.path==='/api/account/findings/import'?reportJSON:normalJSON)(req,res,next));
app.get('/api/health',(_req,res)=>res.status(ready?200:503).json({
  status:ready?'ok':'starting',version:'0.16.0',emailConfigured:mailReady(),
  ciReports:ready && Boolean(setting('github')?.installationId)
}));
app.use('/api',(_req,res,next)=>ready?next():res.status(503).json({error:'The account service is starting. Please try again shortly.'}));
const fail=(message,status=400)=>Object.assign(new Error(message),{status});
const cookie=(res,sid)=>res.cookie(cookieName,sid,{httpOnly:true,secure,sameSite:'strict',path:'/',maxAge:8*3600000});
const sidFrom=req=>{const raw=(req.headers.cookie||'').split(';').map(v=>v.trim()).find(v=>v.startsWith(cookieName+'='))?.split('=')[1];return /^[a-f0-9]{64}$/.test(raw||'')?raw:null;};
app.use('/api',async(req,res,next)=>{try{const sid=sidFrom(req);req.session=sid?(await query('SELECT * FROM sessions WHERE id=? AND expires_at>UTC_TIMESTAMP() AND last_seen>DATE_SUB(UTC_TIMESTAMP(),INTERVAL 30 MINUTE)',[digest(sid)]))[0]:null;if(req.session)await query('UPDATE sessions SET last_seen=UTC_TIMESTAMP() WHERE id=?',[req.session.id]);next();}catch(e){next(e);}});
app.get('/api/bootstrap',async(req,res)=>{if(!req.session){const sid=token(),csrf=token();await query('INSERT INTO sessions (id,user_id,csrf,expires_at,last_seen) VALUES (?,NULL,?,DATE_ADD(UTC_TIMESTAMP(),INTERVAL 1 HOUR),UTC_TIMESTAMP())',[digest(sid),csrf]);cookie(res,sid);req.session={csrf};}res.json({csrf:req.session.csrf,emailConfigured:mailReady(),emailCodesEnabled:await otpEnabled()});});
// Server-to-server handoff endpoints use one-time capabilities, never the browser session or a caller-supplied user ID.
app.post('/api/app-access/consume',async(req,res)=>{if(req.get('origin'))return res.status(403).json({error:'Server exchange only.'});const proof=await consumeAppCode(req.body?.code,req.body?.state);if(!proof)return res.status(401).json({error:'Handoff expired or invalid.'});res.json({proof});});
app.post('/api/app-access/check',async(req,res)=>{if(req.get('origin'))return res.status(403).json({error:'Server exchange only.'});const ok=await checkAppProof(req.body?.proof);res.status(ok?200:401).json({ok});});
app.get('/api/auth/app',async(req,res)=>{res.set('Cache-Control','no-store');if(!req.session?.user_id)return res.redirect(302,'https://user.risvex.io/login/');const state=String(req.query.state||'');if(!/^[a-f0-9]{64}$/.test(state))return res.status(400).send('Invalid sign-in state. Open app.risvex.io again.');const [u]=await query('SELECT id FROM users WHERE id=? AND verified=TRUE',[req.session.user_id]);if(!u)return res.redirect(302,'https://user.risvex.io/login/');const code=await createAppCode(req.session,state);res.set('Content-Security-Policy',"default-src 'none'; script-src 'self'; form-action https://app.risvex.io; base-uri 'none'; frame-ancestors 'none'");res.send('<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Opening RISVEX</title><script src="/assets/handoff.js" defer></script></head><body><form method="post" action="https://app.risvex.io/"><input type="hidden" name="code" value="'+code+'"><input type="hidden" name="state" value="'+state+'"><button>Continue to workspace</button></form></body></html>');});
app.use('/api',(req,res,next)=>{if(['GET','HEAD','OPTIONS'].includes(req.method))return next();if(!allowedOrigin(req.get('origin'))||req.get('sec-fetch-site')==='cross-site')return res.status(403).json({error:'Request origin rejected.'});if(!req.is('application/json')||!req.session||req.get('x-csrf-token')!==req.session.csrf)return res.status(403).json({error:'Your session expired. Refresh the page and try again.'});next();});
async function throttle(key,limit=8){const id=digest(key);await query('INSERT INTO rate_limits (id,hits,expires_at) VALUES (?,1,DATE_ADD(UTC_TIMESTAMP(),INTERVAL 15 MINUTE)) ON DUPLICATE KEY UPDATE hits=IF(expires_at<UTC_TIMESTAMP(),1,hits+1),expires_at=IF(expires_at<UTC_TIMESTAMP(),DATE_ADD(UTC_TIMESTAMP(),INTERVAL 15 MINUTE),expires_at)',[id]);const [r]=await query('SELECT hits FROM rate_limits WHERE id=?',[id]);if(r.hits>limit)throw fail('Too many attempts. Please wait 15 minutes.',429);}
const audit=(q,id,action)=>q('INSERT INTO audit_events (user_id,action) VALUES (?,?)',[id,action]);
const requireMail=()=>{if(!mailReady())throw fail('Account emails are not configured yet. Please contact support@risvex.io.',503);};
const generic='If the address is eligible, an email will arrive shortly. Check your spam folder too.';
async function issue(user,kind){const raw=token();await query('INSERT INTO auth_tokens (id,user_id,kind,expires_at) VALUES (?,?,?,DATE_ADD(UTC_TIMESTAMP(),INTERVAL '+(kind==='reset'?30:60)+' MINUTE))',[digest(raw),user.id,kind]);try{await sendMail(user.email,kind,`${accountOrigin}/${kind==='reset'?'reset-password':'verify-email'}/#token=${raw}`);}catch(e){await query('DELETE FROM auth_tokens WHERE id=?',[digest(raw)]);throw fail('Email could not be delivered. Please try again later or contact support.',503);}}
// Issue the same rotated session after registration and ordinary sign-in.
async function completeSignIn(req, res, user, { activate = false, verificationToken } = {}) {
  const sid = token();
  const redirect = !activate && await isAdmin(user.id) ? 'https://risvex.io/admin/' : workspaceURL;
  await transaction(async q => {
    const [current] = await q('SELECT password_hash,verified FROM users WHERE id=? FOR UPDATE', [user.id]);
    if (!current || current.password_hash !== user.password_hash)
      throw fail('Your account changed. Please sign in again.', 401);
    if (activate && current.verified)
      throw fail('Your email is already verified. Please sign in.', 409);
    if (!activate && !current.verified)
      throw fail('Verify your email to sign in.', 401);
    if (verificationToken) {
      const consumed = await q(
        "DELETE FROM auth_tokens WHERE id=? AND user_id=? AND kind='verify' AND expires_at>UTC_TIMESTAMP()",
        [digest(verificationToken), user.id]
      );
      if (!consumed.affectedRows) throw fail('This verification link is invalid or expired.');
    }
    if (activate) {
      await q('UPDATE users SET verified=TRUE WHERE id=?', [user.id]);
      await q("DELETE FROM auth_tokens WHERE user_id=? AND kind='verify'", [user.id]);
      await audit(q, user.id, 'account.email_verified');
    }
    const previous = await q('DELETE FROM sessions WHERE id=?', [req.session.id]);
    if (!previous.affectedRows) throw fail('Your session expired. Refresh the page and try again.', 403);
    await q(
      'INSERT INTO sessions (id,user_id,csrf,expires_at,last_seen) VALUES (?,?,?,DATE_ADD(UTC_TIMESTAMP(),INTERVAL 8 HOUR),UTC_TIMESTAMP())',
      [digest(sid), user.id, token()]
    );
    await audit(q, user.id, 'account.signed_in');
  });
  cookie(res, sid);
  res.json(activate ? { registered: true, redirect } : { redirect });
}

app.post('/api/auth/register', async (req, res) => {
  requireMail();
  const address = email(req.body.email);
  await throttle('register:'+address, 4);
  await throttle('register-ip:'+req.ip, 40);
  const pass = password(req.body.password);
  const name = String(req.body.name || '').trim();
  const org = String(req.body.organization || '').trim();
  if (name.length < 2 || name.length > 100 || org.length > 120 || req.body.acceptTerms !== true)
    throw fail('Enter your name and accept the terms and privacy notice.');

  const id = randomUUID(), hash = await hashPassword(pass);
  const result = await query('INSERT IGNORE INTO users (id,email,name,organization,password_hash) VALUES (?,?,?,?,?)',
    [id, address, name, org, hash]);
  if (result.affectedRows) await audit(query, id, 'account.registered');
  const [user] = await query('SELECT * FROM users WHERE email=?', [address]);
  if (!user || user.verified || !await checkPassword(pass, user.password_hash))
    return res.json({ message: generic });
  if (!await requireOtp(req, res, user, 'registration', throttle, { force: true })) return;
  await completeSignIn(req, res, user, { activate: true });
});
app.post('/api/auth/resend',async(req,res)=>{email(req.body.email);await throttle('resend-ip:'+req.ip,20);res.json({message:'Sign in with your email and password to request a new registration verification code.'});});
app.post('/api/auth/forgot',async(req,res)=>{requireMail();const address=email(req.body.email);await throttle('mail:'+address,3);await throttle('mail-ip:'+req.ip,40);const [u]=await query('SELECT id,email FROM users WHERE email=?',[address]);if(u)await issue(u,'reset');res.json({message:generic});});
app.post('/api/auth/login', async (req, res) => {
  const address = email(req.body.email);
  await throttle('login:'+address, 12);
  await throttle('login-ip:'+req.ip, 80);
  const [user] = await query('SELECT * FROM users WHERE email=?', [address]);
  const valid = await checkPassword(req.body.password, user?.password_hash || await dummy);
  if (!valid || !user || (!user.verified && !mailReady()))
    throw fail('Email or password is incorrect, or your email has not been verified.', 401);
  const activate = !user.verified;
  if (!await requireOtp(req, res, user, activate ? 'registration' : 'login', throttle, { force: activate })) return;
  await completeSignIn(req, res, user, { activate });
});

app.post('/api/auth/verify', async (req, res) => {
  await throttle('verify-ip:'+req.ip, 40);
  const raw = String(req.body.token || '');
  if (!/^[a-f0-9]{64}$/.test(raw)) throw fail('This verification link is invalid or expired.');
  const [user] = await query(
    "SELECT u.* FROM auth_tokens t JOIN users u ON u.id=t.user_id WHERE t.id=? AND t.kind='verify' AND t.expires_at>UTC_TIMESTAMP()",
    [digest(raw)]
  );
  if (!user || !await checkPassword(req.body.password, user.password_hash))
    throw fail('Invalid link or password. Request a new link or reset your password.');
  if (!await requireOtp(req, res, user, 'registration', throttle)) return;
  await completeSignIn(req, res, user, { activate: true, verificationToken: raw });
  sendMail(user.email, 'welcome', workspaceURL).catch(() => console.error('Welcome email delivery failed'));
});
app.post('/api/auth/reset',async(req,res)=>{await throttle('reset-ip:'+req.ip,40);const raw=String(req.body.token||'');if(!/^[a-f0-9]{64}$/.test(raw))throw fail('This reset link is invalid or expired.');const [t]=await query('SELECT user_id FROM auth_tokens WHERE id=? AND kind=\'reset\' AND expires_at>UTC_TIMESTAMP()',[digest(raw)]);if(!t)throw fail('This reset link is invalid or expired.');const [resetUser]=await query('SELECT * FROM users WHERE id=?',[t.user_id]);if(!await requireOtp(req,res,resetUser,'password-reset',throttle))return;const hash=await hashPassword(password(req.body.password));let address;await transaction(async q=>{const [u]=await q('SELECT email FROM users WHERE id=? FOR UPDATE',[t.user_id]);address=u.email;const r=await q('DELETE FROM auth_tokens WHERE id=? AND kind=\'reset\' AND expires_at>UTC_TIMESTAMP()',[digest(raw)]);if(!r.affectedRows)throw fail('This reset link is invalid or expired.');await q('UPDATE users SET password_hash=?,verified=TRUE WHERE id=?',[hash,t.user_id]);await q('DELETE FROM sessions WHERE user_id=?',[t.user_id]);await q('DELETE FROM auth_tokens WHERE user_id=?',[t.user_id]);await q('DELETE FROM email_otp WHERE user_id=?',[t.user_id]);await audit(q,t.user_id,'account.password_reset');});res.clearCookie(cookieName,{path:'/',secure,sameSite:'strict',httpOnly:true});res.json({message:'Password changed. All sessions were signed out. You can now sign in.'});sendMail(address,'changed',accountOrigin+'/forgot-password/').catch(()=>console.error('Security email delivery failed'));});
app.post('/api/auth/logout',async(req,res)=>{if(req.session?.user_id)await audit(query,req.session.user_id,'account.signed_out');await query('DELETE FROM sessions WHERE id=?',[req.session.id]);res.clearCookie(cookieName,{path:'/',secure,sameSite:'strict',httpOnly:true});res.json({ok:true});});
app.use('/api/account',async(req,res,next)=>{if(!req.session?.user_id)return res.status(401).json({error:'Sign in to continue.'});const [u]=await query('SELECT id,email,name,organization,created_at FROM users WHERE id=? AND verified=TRUE',[req.session.user_id]);if(!u)return res.status(401).json({error:'Sign in to continue.'});req.user=u;next();});
app.get('/api/account',async(req,res)=>res.json({user:req.user,administrator:await isAdmin(req.user.id),repositories:await query('SELECT id,url,name,created_at FROM repositories WHERE user_id=? ORDER BY created_at DESC',[req.user.id]),events:await query('SELECT action,created_at FROM audit_events WHERE user_id=? ORDER BY id DESC LIMIT 30',[req.user.id]),sessions:await query('SELECT created_at,last_seen FROM sessions WHERE user_id=? AND expires_at>UTC_TIMESTAMP() AND last_seen>DATE_SUB(UTC_TIMESTAMP(),INTERVAL 30 MINUTE) ORDER BY created_at DESC',[req.user.id])}));
app.get('/api/account/overview', async (req, res) => {
  const owner = req.user.id;
  const summary = await transaction(async q => {
    const [counts] = await q(`SELECT
      (SELECT COUNT(*) FROM repositories WHERE user_id=?) AS repositories,
      (SELECT COUNT(*) FROM report_imports WHERE user_id=?) AS imports,
      (SELECT COUNT(*) FROM findings WHERE user_id=? AND status IN ('Open','Reviewing')) AS openFindings,
      (SELECT COUNT(*) FROM release_checks WHERE user_id=?) AS checks`, [owner, owner, owner, owner]);
    const imports = await q(`SELECT repository_url,scanner,commit_sha,created_at FROM report_imports
      WHERE user_id=? ORDER BY id DESC LIMIT 3`, [owner]);
    const checks = await q(`SELECT repository_url,decision,commit_sha,created_at FROM release_checks
      WHERE user_id=? ORDER BY created_at DESC,id DESC LIMIT 3`, [owner]);
    return { counts, imports, checks };
  });
  res.json(summary);
});
app.post('/api/account/profile',async(req,res)=>{const name=String(req.body.name||'').trim(),org=String(req.body.organization||'').trim();if(name.length<2||name.length>100||org.length>120)throw fail('Use a name of 2–100 characters and an organization of at most 120 characters.');await transaction(async q=>{await q('UPDATE users SET name=?,organization=? WHERE id=?',[name,org,req.user.id]);await audit(q,req.user.id,'profile.updated');});res.json({message:'Profile updated.'});});
app.post('/api/account/password',async(req,res)=>{await throttle('change:'+req.user.id,8);const [u]=await query('SELECT id,email,password_hash FROM users WHERE id=?',[req.user.id]);if(!await checkPassword(req.body.currentPassword,u.password_hash))throw fail('Current password is incorrect.',401);password(req.body.password);if(!await requireOtp(req,res,u,'password-change',throttle))return;const hash=await hashPassword(password(req.body.password));await transaction(async q=>{const [current]=await q('SELECT password_hash FROM users WHERE id=? FOR UPDATE',[req.user.id]);if(current.password_hash!==u.password_hash)throw fail('Please sign in again.',401);await q('UPDATE users SET password_hash=? WHERE id=?',[hash,req.user.id]);await q('DELETE FROM sessions WHERE user_id=?',[req.user.id]);await q('DELETE FROM auth_tokens WHERE user_id=?',[req.user.id]);await q('DELETE FROM email_otp WHERE user_id=?',[req.user.id]);await audit(q,req.user.id,'account.password_changed');});res.clearCookie(cookieName,{path:'/',secure,sameSite:'strict',httpOnly:true});res.json({message:'Password changed. Sign in again with your new password.'});sendMail(req.user.email,'changed',accountOrigin+'/forgot-password/').catch(()=>console.error('Security email delivery failed'));});
app.post('/api/account/revoke-sessions',async(req,res)=>{const [u]=await query('SELECT * FROM users WHERE id=?',[req.user.id]);if(!await requireOtp(req,res,u,'revoke-sessions',throttle))return;await transaction(async q=>{await q('DELETE FROM sessions WHERE user_id=? AND id<>?',[req.user.id,req.session.id]);await audit(q,req.user.id,'account.other_sessions_revoked');});res.json({message:'Other sessions signed out.'});});
app.post('/api/account/repositories',async(req,res)=>{const url=repository(req.body.url);await transaction(async q=>{await q('SELECT id FROM users WHERE id=? FOR UPDATE',[req.user.id]);const [count]=await q('SELECT COUNT(*) AS n FROM repositories WHERE user_id=?',[req.user.id]);if(count.n>=25)throw fail('The workspace limit is 25 repository references.');await q('INSERT IGNORE INTO repositories (id,user_id,url,name) VALUES (?,?,?,?)',[randomUUID(),req.user.id,url,url.split('/').slice(-2).join('/')]);await audit(q,req.user.id,'repository.reference_added');});res.json({message:'Repository reference saved. GitHub access and scanning are not connected yet.'});});
app.delete('/api/account/repositories/:id',async(req,res)=>{await transaction(async q=>{const r=await q('DELETE FROM repositories WHERE id=? AND user_id=?',[req.params.id,req.user.id]);if(!r.affectedRows)throw fail('Repository not found.',404);await audit(q,req.user.id,'repository.reference_removed');});res.json({message:'Repository reference removed.'});});
app.use('/api/account/github',workspaceGitHub(throttle));
adminRoutes(app,throttle);
findingRoutes(app,throttle);
releaseRoutes(app,throttle);
riskRoutes(app,throttle);
supportRoutes(app,throttle);
app.use('/api',(_req,res)=>res.status(404).json({error:'Endpoint not found.'}));
app.get(['/workspace','/workspace/','/platform-preview','/platform-preview/'],(_req,res)=>res.redirect(302,'https://app.risvex.io/'));
for(const page of ['login','signup','forgot-password','reset-password','verify-email','resend-verification'])app.get(['/'+page,'/'+page+'/'],(_req,res)=>res.redirect(302,accountOrigin+'/'+page+'/'));
for(const page of ['platform','features','solutions','how-it-works','roadmap','research','security','documentation'])app.get(['/'+page,'/'+page+'/'],(_req,res)=>res.redirect(302,page==='platform'?'/product/':'/company/'));
app.get(['/app-shell.html','/platform-preview/index.html'],(_req,res)=>res.redirect(302,'https://app.risvex.io/'));
app.get(['/admin','/admin/'],async(req,res)=>{res.set('Cache-Control','no-store');res.set('X-Robots-Tag','noindex');const sid=sidFrom(req);const [session]=sid?await query('SELECT user_id FROM sessions WHERE id=? AND expires_at>UTC_TIMESTAMP() AND last_seen>DATE_SUB(UTC_TIMESTAMP(),INTERVAL 30 MINUTE)',[digest(sid)]):[];if(!session)return res.redirect(302,accountOrigin+'/login/');if(!await isAdmin(session.user_id))return res.status(403).send('Administrator access required.');res.sendFile(path.join(root,'views/admin.html'));});
app.get('/github/setup/', (_req, res) => {
  res.set({'Cache-Control':'no-store','X-Robots-Tag':'noindex','Referrer-Policy':'no-referrer',
    'Content-Security-Policy':"default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action https://github.com"});
  res.sendFile(path.join(root, 'views/github-setup.html'));
});
app.get('/github/callback/', (_req, res) => {
  res.set({'Cache-Control':'no-store','X-Robots-Tag':'noindex','Referrer-Policy':'no-referrer',
    'Content-Security-Policy':"default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"});
  res.sendFile(path.join(root, 'views/github-callback.html'));
});
app.use(express.static(path.join(root,'public'),{dotfiles:'deny',etag:true,maxAge:0}));
app.use((_req,res)=>res.status(404).sendFile(path.join(root,'public/404.html')));
app.use((err,_req,res,_next)=>{if(err.status===429)res.set('Retry-After','900');const status=err.status||((err.message||'').startsWith('Enter ')||(err.message||'').startsWith('Use ')?400:500);if(status>=500)console.error('Request failed:',err.code||err.name);res.status(status).json({...(err.code==='OTP_INVALID'?{code:'OTP_INVALID'}:{}),error:status>=500&&status!==503?'Something went wrong. Please try again.':err.message});});
async function init(){try{await migrate();if(process.env.NODE_ENV!=='test')await loadSettings();ready=true;console.log('RISVEX database ready');}catch(e){console.error('Database initialization pending:',e.code||e.name);setTimeout(startWorker,15000).unref();}}
function startWorker(){starting=init();}
if(process.env.NODE_ENV!=='test')startWorker();
const cleanup=setInterval(async()=>{if(!ready)return;try{await query('DELETE FROM github_member_states WHERE expires_at<UTC_TIMESTAMP()');await query('DELETE FROM email_otp WHERE expires_at<UTC_TIMESTAMP()');await query('DELETE FROM admin_reauth WHERE expires_at<UTC_TIMESTAMP()');await query('DELETE FROM app_access WHERE expires_at<UTC_TIMESTAMP()');await query('DELETE FROM sessions WHERE expires_at<UTC_TIMESTAMP()');await query('DELETE FROM auth_tokens WHERE expires_at<UTC_TIMESTAMP()');await query('DELETE FROM rate_limits WHERE expires_at<UTC_TIMESTAMP()');}catch{console.error('Cleanup deferred');}},3600000);cleanup.unref();
if(process.env.NODE_ENV!=='test')app.listen(Number(process.env.PORT||3000),'0.0.0.0',()=>console.log('RISVEX listening'));
export {app,init};
