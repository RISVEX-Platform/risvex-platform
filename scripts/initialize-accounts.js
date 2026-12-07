import {migrate,pool,query} from '../lib/database.js';
import {provisionAccounts} from '../lib/provision.js';
async function main(){try{await migrate();await provisionAccounts();const [r]=await query("SELECT COUNT(*) n FROM users WHERE email IN ('admin@risvex.io','hassan@risvex.io')");if(r.n!==2)throw Error('Account initialization incomplete');console.log('Requested accounts initialized. Password setup links remain private.');}finally{await pool.end();}}
main().catch(()=>{console.error('Account initialization failed; existing account addresses may require recovery.');process.exitCode=1;});
