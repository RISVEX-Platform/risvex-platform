import {createCipheriv,createDecipheriv,randomBytes,hkdfSync} from 'node:crypto';
import {query} from './database.js';
let cache={};
function key(){const secret=process.env.SETTINGS_ENCRYPTION_KEY||process.env.DB_PASSWORD;if(!secret)throw Object.assign(Error('Server encryption is unavailable.'),{status:503});return Buffer.from(hkdfSync('sha256',secret,'risvex.io','RISVEX settings encryption v1',32));}
export function seal(value){const iv=randomBytes(12),cipher=createCipheriv('aes-256-gcm',key(),iv);const data=Buffer.concat([cipher.update(JSON.stringify(value),'utf8'),cipher.final()]);return JSON.stringify({v:1,iv:iv.toString('base64'),tag:cipher.getAuthTag().toString('base64'),data:data.toString('base64')});}
export function unseal(raw){const b=JSON.parse(raw);if(b.v!==1)throw Error('Unknown encryption version');const c=createDecipheriv('aes-256-gcm',key(),Buffer.from(b.iv,'base64'));c.setAuthTag(Buffer.from(b.tag,'base64'));return JSON.parse(Buffer.concat([c.update(Buffer.from(b.data,'base64')),c.final()]).toString('utf8'));}
export async function loadSettings(){const next={};for(const r of await query('SELECT name,value FROM system_settings'))next[r.name]=unseal(r.value);cache=next;}
export function setting(name){return cache[name]||null;}
export async function saveSetting(name,value,userId){await query('INSERT INTO system_settings(name,value,updated_by) VALUES(?,?,?) ON DUPLICATE KEY UPDATE value=VALUES(value),updated_by=VALUES(updated_by),updated_at=UTC_TIMESTAMP()',[name,seal(value),userId]);cache={...cache,[name]:value};}
export async function isAdmin(userId){if(!userId)return false;const [r]=await query('SELECT a.user_id FROM admin_members a JOIN users u ON u.id=a.user_id WHERE a.user_id=? AND u.verified=TRUE',[userId]);return Boolean(r);}
export function smtpSettings(){if(process.env.NODE_ENV!=='test'&&setting('smtp'))return setting('smtp');return {host:process.env.SMTP_HOST,port:Number(process.env.SMTP_PORT||465),user:process.env.SMTP_USER,pass:process.env.SMTP_PASS,from:process.env.MAIL_FROM};}
