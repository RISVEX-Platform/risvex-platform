import mysql from 'mysql2/promise';
import { readFileSync } from 'node:fs';

export const pool = mysql.createPool({
  host: process.env.DB_HOST === 'localhost' ? '127.0.0.1' : process.env.DB_HOST || '127.0.0.1',
  port: Number(process.env.DB_PORT || 3306),
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  database: process.env.DB_NAME,
  serverPublicKey: process.env.DB_SERVER_PUBLIC_KEY_FILE
    ? readFileSync(process.env.DB_SERVER_PUBLIC_KEY_FILE)
    : undefined,
  connectionLimit: 5,
  timezone: 'Z',
  dateStrings: true,
  multipleStatements: false
});
export async function query(sql,args=[]){const [rows]=await pool.execute(sql,args);return rows;}
export async function transaction(fn){const c=await pool.getConnection();try{await c.beginTransaction();const q=async(sql,args=[])=>{const [r]=await c.execute(sql,args);return r;};const result=await fn(q);await c.commit();return result;}catch(e){await c.rollback();throw e;}finally{c.release();}}
export async function migrate(){for(const sql of [
`CREATE TABLE IF NOT EXISTS email_otp(id CHAR(64) PRIMARY KEY,user_id CHAR(36) NOT NULL,session_id CHAR(64) NOT NULL,purpose VARCHAR(32) NOT NULL,binding CHAR(64) NOT NULL,code_hash CHAR(64) NOT NULL,attempts INT NOT NULL DEFAULT 0,expires_at DATETIME NOT NULL,INDEX(user_id),INDEX(expires_at))`,
`CREATE TABLE IF NOT EXISTS finding_context(finding_id CHAR(36) PRIMARY KEY,user_id CHAR(36) NOT NULL,configuration TEXT NOT NULL,version INT NOT NULL,updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,INDEX(user_id))`,
`CREATE TABLE IF NOT EXISTS report_imports(id BIGINT AUTO_INCREMENT PRIMARY KEY,user_id CHAR(36) NOT NULL,repository_url VARCHAR(300) NOT NULL,commit_sha VARCHAR(64) NOT NULL,scanner VARCHAR(16) NOT NULL,scanner_errors INT NOT NULL,ignored_count INT NOT NULL,report_digest CHAR(64) NOT NULL,created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,INDEX(user_id))`,
`CREATE TABLE IF NOT EXISTS report_provenance(
 import_id BIGINT PRIMARY KEY, batch_id CHAR(36) NOT NULL, scanner_version VARCHAR(64) NULL,
 outcome VARCHAR(16) NOT NULL, finding_count INT UNSIGNED NULL,
 FOREIGN KEY(import_id) REFERENCES report_imports(id) ON DELETE CASCADE
)`,
`CREATE TABLE IF NOT EXISTS release_policies(id CHAR(36) PRIMARY KEY,user_id CHAR(36) NOT NULL,configuration TEXT NOT NULL,created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,INDEX(user_id))`,
`CREATE TABLE IF NOT EXISTS release_checks(id CHAR(36) PRIMARY KEY,user_id CHAR(36) NOT NULL,repository_url VARCHAR(300) NOT NULL,commit_sha VARCHAR(64) NOT NULL,decision VARCHAR(8) NOT NULL,snapshot MEDIUMTEXT NOT NULL,digest CHAR(64) NOT NULL,created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,INDEX(user_id))`,
`CREATE TABLE IF NOT EXISTS admin_reauth(session_id CHAR(64) PRIMARY KEY,expires_at DATETIME NOT NULL)`,
`CREATE TABLE IF NOT EXISTS admin_members(user_id CHAR(36) PRIMARY KEY,created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)`,
`CREATE TABLE IF NOT EXISTS system_settings(name VARCHAR(40) PRIMARY KEY,value MEDIUMTEXT NOT NULL,updated_by CHAR(36) NOT NULL,updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)`,
`CREATE TABLE IF NOT EXISTS provisioned_accounts(email VARCHAR(254) PRIMARY KEY,created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)`,
`CREATE TABLE IF NOT EXISTS github_events(id VARCHAR(64) PRIMARY KEY,event VARCHAR(60) NOT NULL,action VARCHAR(200) NOT NULL,repository VARCHAR(200) NOT NULL,installation_id VARCHAR(30) NOT NULL,created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)`,
`CREATE TABLE IF NOT EXISTS github_pr_revisions(
 installation_id VARCHAR(30) NOT NULL, repository_id VARCHAR(24) NOT NULL, pr_number BIGINT UNSIGNED NOT NULL,
 base_sha CHAR(40) NOT NULL, head_sha CHAR(40) NOT NULL, delivery_id VARCHAR(64) NOT NULL,
 received_at TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
 PRIMARY KEY(installation_id,repository_id,pr_number,base_sha,head_sha), UNIQUE KEY(delivery_id), INDEX(received_at),
 FOREIGN KEY(delivery_id) REFERENCES github_events(id) ON DELETE CASCADE)`,


`CREATE TABLE IF NOT EXISTS github_ci_reports(
 id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY, installation_id VARCHAR(30) NOT NULL, repository_id VARCHAR(24) NOT NULL,
 run_id BIGINT UNSIGNED NOT NULL, run_attempt BIGINT UNSIGNED NOT NULL, run_number BIGINT UNSIGNED NOT NULL,
 head_sha CHAR(40) NOT NULL, payload_digest CHAR(64) NOT NULL, summary TEXT NOT NULL,
 received_at TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
 UNIQUE KEY ci_attempt(installation_id,repository_id,run_id,run_attempt),
 INDEX ci_head(installation_id,repository_id,head_sha,run_number,run_attempt))`,
`CREATE TABLE IF NOT EXISTS app_access(id CHAR(64) PRIMARY KEY,session_id CHAR(64) NOT NULL,state_hash CHAR(64) NOT NULL,kind VARCHAR(8) NOT NULL,expires_at DATETIME NOT NULL,INDEX(expires_at),INDEX(session_id))`,
`CREATE TABLE IF NOT EXISTS findings(id CHAR(36) PRIMARY KEY,user_id CHAR(36) NOT NULL,fingerprint CHAR(64) NOT NULL,repository_url VARCHAR(300) NOT NULL,commit_sha VARCHAR(64) NOT NULL,rule_id VARCHAR(250) NOT NULL,file_path VARCHAR(500) NOT NULL,line_number INT NOT NULL,column_number INT NOT NULL,severity VARCHAR(12) NOT NULL,message TEXT NOT NULL,status VARCHAR(16) NOT NULL DEFAULT 'Open',created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,UNIQUE KEY owner_fingerprint(user_id,fingerprint),INDEX(user_id))`,
`CREATE TABLE IF NOT EXISTS dependency_observations(
 finding_id CHAR(36) PRIMARY KEY,
 group_digest CHAR(64) NOT NULL,
 scanner VARCHAR(12) NOT NULL,
 advisory VARCHAR(240) NOT NULL,
 package_name VARCHAR(200) NOT NULL,
 installed_version VARCHAR(120) NOT NULL,
 FOREIGN KEY(finding_id) REFERENCES findings(id) ON DELETE CASCADE
)`,
`CREATE TABLE IF NOT EXISTS dependency_aliases(
 finding_id CHAR(36) PRIMARY KEY, alias_digest CHAR(64) NOT NULL,
 FOREIGN KEY(finding_id) REFERENCES dependency_observations(finding_id) ON DELETE CASCADE
)`,
`CREATE TABLE IF NOT EXISTS support_tickets(id CHAR(36) PRIMARY KEY,owner_session CHAR(64) NOT NULL,user_id CHAR(36) NULL,name VARCHAR(100) NOT NULL,email VARCHAR(254) NOT NULL,topic VARCHAR(80) NOT NULL,status VARCHAR(20) NOT NULL DEFAULT 'open',created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,INDEX(owner_session),INDEX(user_id))`,
`CREATE TABLE IF NOT EXISTS support_messages(id BIGINT AUTO_INCREMENT PRIMARY KEY,ticket_id CHAR(36) NOT NULL,author VARCHAR(16) NOT NULL,body TEXT NOT NULL,created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,INDEX(ticket_id))`,
`CREATE TABLE IF NOT EXISTS users (id CHAR(36) PRIMARY KEY,email VARCHAR(254) NOT NULL UNIQUE,name VARCHAR(100) NOT NULL,organization VARCHAR(120) NOT NULL DEFAULT '',password_hash VARCHAR(255) NOT NULL,verified BOOLEAN NOT NULL DEFAULT FALSE,created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)`,
`CREATE TABLE IF NOT EXISTS sessions (id CHAR(64) PRIMARY KEY,user_id CHAR(36) NULL,csrf CHAR(64) NOT NULL,expires_at DATETIME NOT NULL,last_seen DATETIME NOT NULL,created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,INDEX(user_id),INDEX(expires_at))`,
`CREATE TABLE IF NOT EXISTS auth_tokens (id CHAR(64) PRIMARY KEY,user_id CHAR(36) NOT NULL,kind VARCHAR(16) NOT NULL,expires_at DATETIME NOT NULL,INDEX(user_id),INDEX(expires_at))`,
`CREATE TABLE IF NOT EXISTS audit_events (id BIGINT AUTO_INCREMENT PRIMARY KEY,user_id CHAR(36) NOT NULL,action VARCHAR(80) NOT NULL,created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,INDEX(user_id))`,
`CREATE TABLE IF NOT EXISTS repositories (id CHAR(36) PRIMARY KEY,user_id CHAR(36) NOT NULL,url VARCHAR(300) NOT NULL,name VARCHAR(120) NOT NULL,created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,UNIQUE KEY owner_url(user_id,url))`,
`CREATE TABLE IF NOT EXISTS repository_metadata(
  repository_id CHAR(36) PRIMARY KEY, user_id CHAR(36) NOT NULL, github_id VARCHAR(24) NOT NULL,
  visibility VARCHAR(16) NOT NULL, default_branch VARCHAR(255) NOT NULL, archived BOOLEAN NOT NULL,
  checked_at DATETIME NOT NULL, UNIQUE KEY owner_github(user_id,github_id),
  FOREIGN KEY(repository_id) REFERENCES repositories(id) ON DELETE CASCADE)`,
`CREATE TABLE IF NOT EXISTS github_member_links(
  user_id CHAR(36) PRIMARY KEY, link_id CHAR(36) NOT NULL, client_id VARCHAR(100) NOT NULL,
  github_account_id VARCHAR(24) NOT NULL, github_login VARCHAR(100) NOT NULL, credential TEXT NOT NULL,
  FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE)`,
`CREATE TABLE IF NOT EXISTS github_member_states(
  state_hash CHAR(64) PRIMARY KEY, user_id CHAR(36) NOT NULL, session_id CHAR(64) NOT NULL,
  client_id VARCHAR(100) NOT NULL, verifier TEXT NOT NULL, claimed BOOLEAN NOT NULL DEFAULT FALSE,
  expires_at DATETIME NOT NULL, INDEX(expires_at), INDEX(user_id),
  FOREIGN KEY(session_id) REFERENCES sessions(id) ON DELETE CASCADE)`,
`CREATE TABLE IF NOT EXISTS github_release_publications(
 release_id CHAR(36) PRIMARY KEY, check_run_id VARCHAR(24) NOT NULL,
 FOREIGN KEY(release_id) REFERENCES release_checks(id) ON DELETE CASCADE)`,
`CREATE TABLE IF NOT EXISTS github_registration_states(
 session_id CHAR(64) PRIMARY KEY, admin_id CHAR(36) NOT NULL, state_hash CHAR(64) NOT NULL,
 expires_at DATETIME NOT NULL, FOREIGN KEY(session_id) REFERENCES sessions(id) ON DELETE CASCADE)`,
`CREATE TABLE IF NOT EXISTS rate_limits (id CHAR(64) PRIMARY KEY,hits INT NOT NULL,expires_at DATETIME NOT NULL,INDEX(expires_at))`
])await query(sql);}
