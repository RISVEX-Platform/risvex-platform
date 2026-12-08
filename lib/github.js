import {createPrivateKey,sign,createHmac,timingSafeEqual} from 'node:crypto';
import {setting} from './settings.js';
import {transaction} from './database.js';
const bad=(message,status=400)=>Object.assign(Error(message),{status});
export function validateGitHub(input,prior={}){const appId=String(input.appId||'').trim(),installationId=String(input.installationId||'').trim();if(!/^[1-9][0-9]{0,14}$/.test(appId)||!/^([1-9][0-9]{0,14})?$/.test(installationId))throw bad('Enter a numeric App ID and, if installed, Installation ID.');const privateKey=input.privateKey||prior.privateKey,webhookSecret=input.webhookSecret||prior.webhookSecret;if(typeof privateKey!=='string'||privateKey.length>20000)throw bad('Add the GitHub App PEM private key.');try{const k=createPrivateKey(privateKey);if(k.asymmetricKeyType!=='rsa'||k.asymmetricKeyDetails.modulusLength<2048)throw Error();}catch{throw bad('Use a valid RSA private key of at least 2048 bits.');}if(typeof webhookSecret!=='string'||webhookSecret.length<32||webhookSecret.length>256)throw bad('Use a webhook secret of 32–256 characters.');return {appId,installationId,privateKey,webhookSecret};}
export function appJWT(config){const now=Math.floor(Date.now()/1000),enc=o=>Buffer.from(JSON.stringify(o)).toString('base64url');const body=enc({alg:'RS256',typ:'JWT'})+'.'+enc({iat:now-60,exp:now+540,iss:config.appId});return body+'.'+sign('RSA-SHA256',Buffer.from(body),config.privateKey).toString('base64url');}
async function github(path,token,method='GET',body){const r=await fetch('https://api.github.com'+path,{method,redirect:'error',signal:AbortSignal.timeout(15000),headers:{Authorization:'Bearer '+token,Accept:'application/vnd.github+json','X-GitHub-Api-Version':'2022-11-28','User-Agent':'RISVEX','Content-Type':'application/json'},...(body?{body:JSON.stringify(body)}:{})});if(!r.ok)throw bad('GitHub rejected the request ('+r.status+'). Check the App ID, private key, installation and permissions.',502);return r.json();}
export async function verifyGitHub(){const c=setting('github');if(!c)throw bad('Save your GitHub App settings first.');const r=await github('/app',appJWT(c));return {name:r.name,slug:r.slug,url:r.html_url};}
export async function syncGitHub(){const c=setting('github');if(!c?.installationId)throw bad('Save an Installation ID first.');const r=await github('/app/installations/'+c.installationId+'/access_tokens',appJWT(c),'POST',{permissions:{metadata:'read'}});let list=[];for(let page=1;page<=10;page++){const result=await github('/installation/repositories?per_page=100&page='+page,r.token);list.push(...result.repositories);if(result.repositories.length<100)break;}return {repositories:list.map(x=>({id:x.id,name:x.full_name,private:x.private,url:x.html_url,defaultBranch:x.default_branch})),limited:list.length>=1000};}
export function signatureValid(body,signature,secret){if(!Buffer.isBuffer(body)||typeof signature!=='string'||!/^sha256=[a-f0-9]{64}$/.test(signature))return false;const expected='sha256='+createHmac('sha256',secret).update(body).digest('hex');return timingSafeEqual(Buffer.from(expected),Buffer.from(signature));}
const intakeActions = new Set(['opened', 'reopened', 'synchronize', 'ready_for_review']);
const positiveId = value => Number.isSafeInteger(value) && value > 0;
const commitSha = value => typeof value === 'string' && /^[a-f0-9]{40}$/.test(value);

function pullRequestRevision(event, payload) {
  if (event !== 'pull_request' || !intakeActions.has(payload.action)) return null;
  const pr = payload.pull_request;
  if (pr?.state !== 'open' || !positiveId(payload.installation?.id) ||
      !positiveId(payload.repository?.id) || pr.base?.repo?.id !== payload.repository.id ||
      !positiveId(payload.number) || pr.number !== payload.number ||
      !commitSha(pr.base?.sha) || !commitSha(pr.head?.sha) ||
      typeof payload.repository.full_name !== 'string' || payload.repository.full_name.length > 200 ||
      !/^[\w.-]+\/[\w.-]+$/.test(payload.repository.full_name))
    throw bad('Incomplete pull request revision.', 422);
  return [String(payload.installation.id), String(payload.repository.id), payload.number, pr.base.sha, pr.head.sha];
}

export function createGitHubWebhook(getConfig = () => setting('github'), transact = transaction) {
  return async function(req, res) {
    const config = getConfig();
    if (!config?.webhookSecret) return res.status(503).json({error:'GitHub integration is not configured.'});
    if (!signatureValid(req.body, req.get('x-hub-signature-256'), config.webhookSecret))
      return res.status(401).json({error:'Invalid webhook signature.'});
    const id = req.get('x-github-delivery'), event = req.get('x-github-event');
    if (!/^[a-f0-9-]{20,64}$/i.test(id || '') || !/^\w{1,60}$/.test(event || ''))
      return res.status(400).json({error:'Invalid webhook headers.'});
    let payload;
    try { payload = JSON.parse(req.body.toString()); }
    catch { return res.status(400).json({error:'Invalid JSON.'}); }
    if (!payload || typeof payload !== 'object' || Array.isArray(payload))
      return res.status(400).json({error:'Invalid event.'});
    const installation = String(payload.installation?.id || '');
    if (event !== 'ping' && config.installationId && installation !== config.installationId)
      return res.status(403).json({error:'Installation mismatch.'});
    const clean = value => typeof value === 'string' ? value.slice(0,200) : '';
    try {
      const revision = pullRequestRevision(event, payload);
      const duplicate = await transact(async q => {
        try {
          await q('INSERT INTO github_events(id,event,action,repository,installation_id) VALUES(?,?,?,?,?)',
            [id,event,clean(payload.action),clean(payload.repository?.full_name),installation.slice(0,30)]);
        } catch (error) {
          if (error.code === 'ER_DUP_ENTRY') return true;
          throw error;
        }
        if (revision) {
          await q(`INSERT INTO github_pr_revisions(installation_id,repository_id,pr_number,base_sha,head_sha,delivery_id)
            VALUES(?,?,?,?,?,?) ON DUPLICATE KEY UPDATE delivery_id=github_pr_revisions.delivery_id`, [...revision,id]);
        }
        return false;
      });
      if (revision && !duplicate && process.env.NODE_ENV !== 'test') {
        console.info('GitHub PR revision received', id, payload.pull_request.head.sha);
      }
      return res.status(202).json({accepted:true,duplicate});
    } catch (error) {
      if (error.status === 422) return res.status(422).json({error:error.message});
      return res.status(503).json({error:'Webhook storage unavailable. Retry later.'});
    }
  };
}
export const githubWebhook = createGitHubWebhook();
