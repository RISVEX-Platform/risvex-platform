# Email security codes

Configure SMTP in Administration → Email, verify the connection, then choose Activate email security codes. Activation requires recent administrator password confirmation and a delivered code entered by the administrator. This avoids enabling email-dependent login before proving delivery. No automatic bypass occurs after activation: delivery failures block new code requests. Existing sessions remain until normal expiry.

Registration always requires a code when SMTP is configured. Already-created unverified users can sign in with their chosen password to request a new registration code. The old resend page directs them to sign-in; it no longer issues a verification link. Previously issued verification links remain supported during migration.

Once activated, every sign-in requires an email code, including new-IP logins. This intentionally avoids trusting proxy/client IP headers as an authentication factor. Password changes, password-reset completion, revoking other sessions and administrator unlocks require codes. Administrator unlock grants ten minutes for protected configuration and invitations. Ordinary profile edits and sign-out do not require codes.

Eight decimal digits from a cryptographic generator, 10-minute TTL, five attempts, at most five issued codes per account per 15 minutes. HMAC-SHA256 keyed from the server encryption key or existing database password; no plaintext codes in database or logs. Challenges bind to user password state, browser session, purpose and complete request payload. Resend replaces previous challenges for that session/purpose. Codes are consumed atomically, and password changes invalidate outstanding challenges. Database-key rotation invalidates pending codes.

This is email verification, not phishing-resistant authentication. Authenticator-app/passkey enrollment and offline recovery codes are not implemented. Keep mail delivery operational; if delivery fails after activation and no session remains, the hosting operator must restore SMTP or perform an authenticated operational recovery. No hidden backdoor or automatic failure bypass is provided.

Existing admin bootstrap password setup links still work while security codes are awaiting activation. Website accounts are separate from actual email mailboxes.
