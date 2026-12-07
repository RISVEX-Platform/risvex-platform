# RISVEX v0.2 — deployment and email activation

Target: https://risvex.io (not inbox.risvex.io).

## Hostinger Node.js settings
Node 22; Express; root `.`; output directory `.`; entry `server.js`; npm; build script field `build` (Hostinger runs `npm run build`).
The source archive includes existing public pages and all 42 catalog pages/images.
No passwords, API keys, or database secrets are included.

## Email: one private setup step
In hPanel → Websites → risvex.io → Node.js → Environment variables, retain every existing DB_* and DATABASE_URL variable. Add:

| Key | Value |
| --- | --- |
| APP_URL | https://risvex.io |
| NODE_ENV | production |
| SMTP_HOST | smtp.hostinger.com |
| SMTP_PORT | 465 |
| SMTP_USER | support@risvex.io |
| SMTP_PASS | The actual support mailbox password; enter privately in hPanel |
| MAIL_FROM | RISVEX <support@risvex.io> |

Save and restart the application. Do not share the password in chat or put it in the ZIP/source files. Do not replace existing database values with `********`.
Hostinger reference: https://www.hostinger.com/support/1575756-how-to-get-email-account-configuration-details-for-hostinger-email/

Account creation and email recovery remain disabled while SMTP variables are missing. Once configured, use your own email to complete signup, verify the message, sign in, save a repository, request password reset, and confirm that old sessions stop working. Email delivery, spam placement, provider limits and end-to-end registration require this acceptance test.

## Frontend
/platform-preview/ is the public 42-module interface.
/workspace/ loads authenticated account data after sign-in.
/login/, /signup/, /forgot-password/, /reset-password/, /verify-email/, /resend-verification/ are account screens.
Each roadmap module has configuration fields, workflow states and evidence placeholders. Local draft save, clear and JSON export operate only in the browser. Risk scoring is an illustrative formula explorer. Drafts must not contain credentials or sensitive code.

## Security implementation
Scrypt password hashes with independent salts; 256-bit opaque session and action tokens; only token digests stored; HttpOnly Secure SameSite=Strict cookies; exact origin and CSRF checks on mutations; server-side account isolation; parameterized queries; 30-minute idle and 8-hour absolute session expiry; 30-minute reset and 60-minute verification links; transactional single-use token consumption; password changes revoke sessions/tokens; durable per-account rate limits; CSP, no-store API responses and other security headers. No untrusted code executes on the web host.

TRUST_PROXY_HOPS defaults to 0. This ignores untrusted forwarded IP headers but can aggregate IP limits behind the hosting proxy. Verify the actual trusted proxy topology before changing it; do not set trust proxy to true or blindly trust X-Forwarded-For.

Email verification requires the registration password to reduce pre-registration account takeover risk. Forgotten-password completion proves email possession and sets a new password. No demo credentials, universal reset tokens, or first-user admin promotion exist.

## Tests
`npm test` runs unit checks. When DB_NAME and DB_USER are available, it also runs an integration test with disposable random example.invalid accounts, covering login, unverified account rejection, CSRF/origin rejection, password reset, expired/single-use tokens, session revocation and repository isolation. Test rows are removed in finally. SMTP delivery is deliberately excluded from automated tests.

## Scope
Account lifecycle and individual repository references are the backend foundation. Team roles, GitHub App access, scanners, AI, jobs, cloud connectors, payments, evidence production and all evaluated security outcomes are not implemented by the 42-screen frontend. Keep execution workers separate from Hostinger web hosting. Audit data and user records remain until a support-handled deletion; no automatic account deletion workflow is claimed.

## Separated sites — 17 November 2026

- risvex.io / www: Node application serving the public company site and central API.
- app.risvex.io: static workspace in its existing public_html/app root.
- user.risvex.io: static authentication pages in public_html/user.
- support.risvex.io: static help portal in public_html/support.
- partner.risvex.io and inbox.risvex.io are not modified.

The subdomain bundles are in subdomains/{app,user,support}. Deploy each bundle only to the matching subdomain, never to the main Node website or inbox. The public website has no feature-count or roadmap navigation. Detailed tools are grouped inside the workspace. Screens for unconnected integrations still report their unavailable status rather than inventing results.

### Identity across sites

The account UI lives on user.risvex.io. The central API and database remain on risvex.io. Browser requests use credentials:include and an exact HTTPS CORS allowlist. The Secure, HttpOnly, SameSite=Strict, __Host-risvex session cookie stays host-only on risvex.io; no parent-domain cookie is shared with inbox or partner. CSRF tokens remain in memory. Credentials, passwords and session identifiers are never saved in localStorage. Sign-in returns a fixed app.risvex.io destination; caller-provided redirect URLs are not accepted. Email verification and recovery links now use user.risvex.io.

### Mail settings to add privately in hPanel

Keep all existing DB_* and DATABASE_URL values unchanged. Add SMTP_HOST=smtp.hostinger.com, SMTP_PORT=465, SMTP_USER=support@risvex.io, SMTP_PASS=the mailbox password, MAIL_FROM=RISVEX <support@risvex.io>. Never send the password in chat or commit it in a ZIP. After saving/restarting, confirm /api/health emailConfigured=true and test a real signup, verification and password reset. The current implementation deliberately refuses registration when mail is not configured.

### Support conversations

Contact submissions are stored in MySQL support_tickets and support_messages. Threads auto-refresh every 15 seconds. They do not imply a staffed live-chat operator, WhatsApp integration or email notification. The page states this limitation. Guests can access a conversation only using their current server session; signed-in users can also access their own account's conversations. Session expiry may end guest access, so keep the displayed reference. The same server-side ownership check applies to reads and replies. A request email is user-supplied and must not be treated as proof of identity.

To staff support: first create and verify the intended staff account normally. Privately add SUPPORT_ADMIN_EMAILS with a comma-separated allowlist of verified account email addresses, then restart. Sign in through user.risvex.io and open support.risvex.io: the conversation selector shows the support inbox and replies are marked RISVEX team. Never allow the first registrant to automatically become an administrator. No staff addresses are granted by default. Mail notification transport for support tickets is not implemented in this release; staff must monitor the portal. Define a retention/deletion process for support records before scaling customer support.

### Validation

The build includes exact-origin allowlist tests and database-backed tests for CORS, authentication, CSRF, token replay/expiry, password/session changes, repository ownership and support-thread isolation. Database test users and their records are disposable; no existing customer records are modified by tests. Production email delivery and an authenticated real-browser account journey still require the privately configured mailbox.

## Findings import release — 18 November 2026

The Security → Canonical findings screen now imports Semgrep JSON, stores selected finding metadata per account, filters/searches saved results, records review states and exports JSON. Run scanners outside the web server. Import requires a verified signed-in account, a GitHub repository URL and the scanned commit SHA. Maximum 500 results / 900 KB upload and 1,000 stored findings per account. Server request limit is 1 MB. Imports are atomic and account-scoped.

Semgrep field adapter reference: https://github.com/semgrep/semgrep-interfaces/blob/main/semgrep_output_v1.jsonschema (reviewed 18 November 2026). Fields retained: rule, relative file path, line/column, severity and message. Raw snippets, fixes, traces and unknown fields are discarded rather than stored. Messages can still contain sensitive content: review/redact before upload. ERROR maps to High, WARNING to Medium; modern Critical/High/Medium/Low/Info severities are preserved. Imported scanner error count is surfaced as incomplete coverage, not a clean scan claim.

Exact deduplication is conservative and scoped to repository + commit + rule + path + line + column. This is not stable fingerprinting across moved code, semantic deduplication across scanners or proof of a fix. Open / Reviewing / Dismissed are human triage states only. No scanner is executed by uploading a report.

Brand updates use the supplied transparent PNG and WebP loader without changing their artwork. The loader indicates real API requests and never blocks the page. Reduced-motion users receive the static mark. Support includes the user-specified Instagram and Facebook handles risvex.io and telephone +12243778675; these are contact links, not social inbox integrations.

Next implementation priorities: enable SMTP and real account acceptance; add Trivy/OSV and redacted Gitleaks adapters; add a GitHub App using privately configured credentials; evaluate stable fingerprints with labelled fixtures; then implement separate restricted verification workers. No credentials or paid resources are provisioned automatically. The main web host must not execute untrusted repository code.

## Theme and protected app — 18 November 2026

Release 0.5.0 adds light/dark controls on public, account, support and app pages. Preferences are stored locally per website origin; no credentials are stored with them. Light mode uses a muted blue-gray background. The public technology strip is pausable and respects reduced motion. Labels describe the intended ecosystem, not active integrations. Support uses accessible Instagram/Facebook/LinkedIn icons; the LinkedIn link preserves the previously supplied company URL https://www.linkedin.com/company/risvex/.

The app subdomain now requires PHP with curl and sessions. index.php is the entry point. dashboard.html is denied to direct HTTP requests by .htaccess and is served only after the server confirms an authenticated account session. An anonymous request redirects through risvex.io/api/auth/app to user.risvex.io/login/. Authentication handoff uses a random browser-session nonce, a single-use hashed code valid for 60 seconds, and a proof retained only in the PHP server session. The proof is checked against the original Node account session on each dashboard request; logout, password reset, session revocation and expiry invalidate it. Cookies are Secure, HttpOnly and host-only. Never deploy this app bundle as plain static hosting without PHP or remove the dashboard deny rule.

Only assets remain public. Private account data continues to require API authorization independently of the page gate. The client also rechecks identity on restored pages, tab visibility and periodic visible-page checks. PHP validation fails closed with a 503 if the central service is unavailable. The app-access consume/check endpoints accept server-to-server capability requests only and reject browser Origin headers. No caller-supplied account IDs are trusted.

## Release 0.6 — named pages and additional import adapters
The UI uses a single dark palette and named paths. Product and Company are public pages. Workspace routes (including /findings/, /settings/, and /workflows/<name>/) all pass through the PHP session gate on reload. No numbered hash routes are advertised. Reduced-motion OS settings still stop decorative motion.

Report imports now accept `scanner: semgrep|trivy|gitleaks` (default semgrep). Trivy imports Results[].Vulnerabilities only, reports skipped Secrets/Misconfigurations/Licenses counts, retains UNKNOWN severity, and uses line 0 to mean no source line supplied. Its identity includes package and installed version. Gitleaks uses a fixed metadata-only message and never persists Secret, Match, Description or author fields; severity High is an explicit RISVEX default. All imports remain tenant-scoped and transactional. These are uploaded reports, not live scanner execution. They are conservative exact duplicate identities, not cross-commit research fingerprints.

## Administration (release 0.7)
Open https://risvex.io/admin/ after activating the administrator account. Main-host session and a database administrator membership are required; an email string alone never grants a role. Administrator sign-in returns this page. Members use app.risvex.io.

Email: choose the SMTP provider, port 465 or 587, mailbox username, mailbox/app password, and sender email. Save, verify connection, then send a confirmation email to the administrator inbox. This writes encrypted database configuration and takes effect immediately. It does not create mailboxes or configure SPF/DKIM at the email provider. The SMTP hostname is selected from a fixed provider list to prevent internal-network targets. Existing credentials are retained when secret fields are blank and are never returned by the settings API.

GitHub: create a GitHub App in the account that owns the repositories. Enable its webhook with URL https://risvex.io/api/integrations/github/webhook, JSON content type, and a 32+ character webhook secret. Install the app on the repositories you intend to connect. Enter App ID, Installation ID, downloaded RSA PEM private key and the same webhook secret in Administration. Verify the app and load repositories. Metadata access is used for the current repository listing. Subscribe to installation/repository/pull-request events as appropriate. Webhook signatures and installation binding are checked; duplicate deliveries are ignored. Only event metadata is retained. No scanner is started by these events yet, and administrator repository access is not shared with other user accounts.

Support: the administrator can view all conversations, reply, close and reopen them. The open admin inbox refreshes every five seconds; the customer view refreshes every fifteen seconds. Replies are database-backed polling, not staffed presence indicators or WebSocket push. A customer reply reopens a closed conversation.

Protected integration changes and invitations require re-entering the administrator password; authorization expires after ten minutes. Invitations depend on working SMTP. Activity is recorded without credentials or message bodies. Accounts display membership and activation status but never password hashes.

Encryption: AES-256-GCM uses a key derived with HKDF from SETTINGS_ENCRYPTION_KEY when set, otherwise the existing server-only DB_PASSWORD. Neither key is persisted in source. Keep the selected server secret stable: changing it requires migration/re-entry of stored integration settings. Database-only exports do not contain the encryption key. Deployment never replaces masked Hostinger environment values.

One-time account provisioning uses private/account-seeds.json containing ONLY token digests, never raw setup tokens or passwords. scripts/initialize-accounts.js is run once through the deploy-admin script and is idempotent using provisioned_accounts. Setup links are delivered privately outside the deployment archive and expire after 24 hours. Setting a password consumes its link and revokes existing sessions. Normal password policy requires 15–128 characters. The main .htaccess blocks private, scripts, views, source and test directories from direct access.
