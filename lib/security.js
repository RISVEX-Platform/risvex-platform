import {randomBytes, createHash, scrypt as derive, timingSafeEqual} from 'node:crypto';
import {promisify} from 'node:util';
const scrypt=promisify(derive);
export const token=()=>randomBytes(32).toString('hex');
export const digest=s=>createHash('sha256').update(s).digest('hex');
export const escape=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
export function email(v){if(typeof v!=='string'||v.length>254)throw new Error('Enter a valid email address.');v=v.trim().toLowerCase();if(!/^[A-Za-z0-9.!#$%&'*+\/=?^_`{|}~-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$/.test(v)||v.startsWith('.')||v.includes('..')||v.includes('.@'))throw new Error('Enter a valid email address.');return v;}
export function password(v){if(typeof v!=='string'||v.length<15||v.length>128)throw new Error('Use a password between 15 and 128 characters.');return v;}
export async function hashPassword(v){const salt=randomBytes(16).toString('hex');const key=await scrypt(v,salt,64,{N:32768,r:8,p:1,maxmem:64*1024*1024});return `scrypt$${salt}$${key.toString('hex')}`;}
export async function checkPassword(v,hash){if(typeof v!=='string'||v.length>128)return false;const [,salt,key]=hash.split('$');const actual=await scrypt(v,salt,64,{N:32768,r:8,p:1,maxmem:64*1024*1024});return timingSafeEqual(actual,Buffer.from(key,'hex'));}
export function repository(v){if(typeof v!=='string'||!/^https:\/\/github\.com\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+\/?$/.test(v))throw new Error('Use a GitHub repository URL, such as https://github.com/team/project.');return v.replace(/\/$/,'').replace(/\.git$/,'');}
