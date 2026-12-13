import {readFile} from 'node:fs/promises';
import {randomUUID} from 'node:crypto';
import {transaction} from './database.js';
import {hashPassword,token} from './security.js';
export async function provisionAccounts(){
 const seeds=JSON.parse(await readFile(new URL('../private/account-seeds.json',import.meta.url),'utf8'));
 for(const seed of seeds){await transaction(async q=>{const claimed=await q('INSERT IGNORE INTO provisioned_accounts(email) VALUES(?)',[seed.email]);if(!claimed.affectedRows)return;const [existing]=await q('SELECT id FROM users WHERE email=? FOR UPDATE',[seed.email]);const id=existing?.id||randomUUID();if(!existing)await q('INSERT INTO users(id,email,name,password_hash,verified) VALUES(?,?,?,?,FALSE)',[id,seed.email,seed.name,await hashPassword(token())]);if(seed.admin)await q('INSERT IGNORE INTO admin_members(user_id) VALUES(?)',[id]);await q('INSERT INTO auth_tokens(id,user_id,kind,expires_at) VALUES(?,?,\'reset\',DATE_ADD(UTC_TIMESTAMP(),INTERVAL 24 HOUR))',[seed.tokenHash,id]);});}
}
