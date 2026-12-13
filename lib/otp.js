import {randomInt,randomBytes,createHmac,timingSafeEqual} from 'node:crypto';
import {query,transaction} from './database.js';
import {setting,unseal} from './settings.js';
import {sendMail,mailReady} from './mail.js';
import {digest} from './security.js';
export async function otpEnabled(){
 // Test processes use isolated in-memory settings, as SMTP tests do.
 if(process.env.NODE_ENV==='test')return setting('security')?.otpEnabled===true;
 // Read the authoritative setting on every protected request: another worker
 // may have activated it. Database/decryption errors must fail closed.
 const [row]=await query("SELECT value FROM system_settings WHERE name='security'");
 return row?unseal(row.value)?.otpEnabled===true:false;
}
const fail=(message,status=400,code='OTP_INVALID')=>Object.assign(Error(message),{status,code});
export function otpDigest(id,code){const key=process.env.SETTINGS_ENCRYPTION_KEY||process.env.DB_PASSWORD;if(!key)throw fail('Email verification is unavailable.',503,'OTP_UNAVAILABLE');return createHmac('sha256',key).update('risvex-otp-v1:'+id+':'+code).digest('hex');}
export const newOtp=()=>String(randomInt(0,100000000)).padStart(8,'0');
export function binding(req,user,purpose){const {otpId,otpCode,...body}=req.body;return digest(JSON.stringify([user.id,user.password_hash||'',purpose,req.session.id,body]));}
export async function consumeOtp({id,code,userId,sessionId,purpose,bound}){
 if(typeof id!=='string'||! /^[a-f0-9]{64}$/.test(id)||typeof code!=='string'||! /^\d{8}$/.test(code))throw fail('Enter the eight-digit code from your email.');
 const ok=await transaction(async q=>{const [row]=await q('SELECT * FROM email_otp WHERE id=? AND expires_at>UTC_TIMESTAMP() FOR UPDATE',[id]);if(!row||row.user_id!==userId||row.session_id!==sessionId||row.purpose!==purpose||row.binding!==bound||row.attempts>=5)return false;
 const actual=otpDigest(id,code);if(!timingSafeEqual(Buffer.from(actual,'hex'),Buffer.from(row.code_hash,'hex'))){await q('UPDATE email_otp SET attempts=attempts+1 WHERE id=?',[id]);return false;}
 await q('DELETE FROM email_otp WHERE id=?',[id]);return true;});
 if(!ok)throw fail('The code is incorrect, expired or already used. After five attempts, request a new code.');
}
export async function requireOtp(req,res,user,purpose,throttle,{force=false,send=sendMail}={}){
 if(!force&&!await otpEnabled())return true;
 const bound=binding(req,user,purpose);
 if(req.body.otpId){await consumeOtp({id:req.body.otpId,code:req.body.otpCode,userId:user.id,sessionId:req.session.id,purpose,bound});return true;}
 if(!mailReady())throw fail('Email verification is required, but delivery is unavailable. Contact support.',503,'OTP_UNAVAILABLE');
 await throttle('otp-user:'+user.id,5);const id=randomBytes(32).toString('hex'),code=newOtp();
 await transaction(async q=>{await q('SELECT id FROM users WHERE id=? FOR UPDATE',[user.id]);await q('DELETE FROM email_otp WHERE user_id=? AND purpose=? AND session_id=?',[user.id,purpose,req.session.id]);await q('INSERT INTO email_otp(id,user_id,session_id,purpose,binding,code_hash,expires_at) VALUES(?,?,?,?,?,?,DATE_ADD(UTC_TIMESTAMP(),INTERVAL 10 MINUTE))',[id,user.id,req.session.id,purpose,bound,otpDigest(id,code)]);});
 try{await send(user.email,'otp',{code,purpose});}catch{await query('DELETE FROM email_otp WHERE id=?',[id]);throw fail('We could not send your verification code. Try again later.',503,'OTP_UNAVAILABLE');}
 res.status(202).json({otpRequired:true,otpId:id,message:'Enter the eight-digit code sent to your account email. It expires in 10 minutes.'});return false;
}
