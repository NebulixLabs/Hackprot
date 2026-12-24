# The Mandatory 40 Security Checks — Full Execution Guide

Run **all 40** on every review. Output table columns:
`| # | Check | Status (PASS/FAIL/WARN/N/A) | Severity | Evidence | Fix | Verification |`

Status rules: `PASS` = verified with evidence; `FAIL` = exploitable/missing critical control; `WARN` = partial/needs hardening; `N/A` = genuinely not applicable (state reason in Evidence). Severity: Critical / High / Medium / Low / Info.

---

### 1. Hardcoded secrets in source & git history
Inspect: `gitleaks detect --source . --verbose`, `trufflehog git file://. --only-verified`, `detect-secrets scan`, search `sk-`, `AIza`, `ghp_`, `AKIA`, `xoxb-`, `-----BEGIN PRIVATE KEY-----`, `password=`, `service_role`. Check git history, forks, wikis, issues. Pass: zero verified secrets; `.env`, `*.pem`, `*service-account*.json` gitignored. Fix: rotate first, then purge history (`git-filter-repo`), add pre-commit hook.

### 2. Client bundle / HTML / JS / CSS / source maps / browser storage exposure
Inspect: production build `grep -R "sk-\|Bearer\|secret\|apiKey" dist/ .next/static/`; DevTools Network + Sources + Application; check `.js.map` not public; no secrets in `<meta>`, comments, `data-*`, hidden inputs, `localStorage`, `sessionStorage`, IndexedDB, cookies, URLs. Pass: only publishable scoped keys; session cookie `HttpOnly`. Fix: move to server proxy / scoped key.

### 3. Environment separation & `.env` hygiene
Inspect: separate dev/staging/prod env, `.env.example` with placeholders (no real values), `.env` in `.gitignore` and not deployable to static folder, no production secrets in local dev configs, secret rotation documented. Pass: prod secrets only in server secret store.

### 4. Dependency vulnerabilities (SCA)
Inspect: `npm audit --omit=dev`, `pip-audit`, `composer audit`, `mvn dependency:analyze`, `bundle audit`, `trivy fs .`, `osv-scanner`. Pass: no Critical/High known CVEs reachable at runtime; patch or isolate with documented exception.

### 5. Supply-chain integrity
Inspect: lockfile committed (`package-lock.json`, `pnpm-lock.yaml`, `poetry.lock`, `Cargo.lock`), exact/pinned versions for CI actions (by SHA), no typosquatted packages, SBOM generated (Syft), package provenance/signatures, unused dependencies removed.

### 6. Transport security
Inspect: HTTPS everywhere, valid non-expired cert, TLS 1.2+/1.3 only (`testssl.sh`), HSTS header (`max-age>=31536000; includeSubDomains`), no mixed content, redirect HTTP→HTTPS, secure WebSocket (`wss://`), secure cookies.

### 7. Security headers
Inspect response of main document + API: `Content-Security-Policy` (no `unsafe-inline`/`unsafe-eval` or nonces/hashes, `object-src 'none'`, `base-uri 'none'`, `frame-ancestors`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`/`SAMEORIGIN`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy`, `Cross-Origin-Opener-Policy` where relevant, `Cache-Control: no-store` on auth/admin responses.

### 8. CORS policy
Inspect: `Access-Control-Allow-Origin` explicit allowlist, never `*` with `Access-Control-Allow-Credentials: true`, `Vary: Origin`, allowed methods/headers minimal, preflight handled, test unlisted origin is rejected.

### 9. Password hashing & MFA strength
Inspect: Argon2id/bcrypt/scrypt with adequate parameters; no plaintext/MD5/SHA1; MFA available and mandatory for admins (passkey/TOTP); breached-password screening; sane password length/paste policy.

### 10. Session management
Inspect: CSPRNG session IDs, `HttpOnly; Secure; SameSite`, idle + absolute expiry, rotation on login/privilege change, server-side revocation on logout/password change/MFA reset, concurrent session handling, session fixation test (pre-login cookie not reused), admin cookie `SameSite=Strict`.

### 11. JWT / token hygiene
Inspect (if JWT used): algorithm allowlist (reject `none` and unexpected alg), RS256/EdDSA with trusted JWKS, validate `iss`, `aud`, `exp`, `nbf`, short access TTL, refresh token rotation + reuse detection + revocation, not stored in `localStorage`, no sensitive data in payload (base64 is readable).

### 12. Object-level authorization (IDOR / BOLA)
Inspect: for **every** endpoint taking an ID, run two-user test (A accesses B's resource → 403/404); DB queries scoped to authenticated owner/tenant; no sequential predictable IDs as a security assumption; tests cover GET/PUT/PATCH/DELETE and nested resources.

### 13. Function-level authorization & RBAC
Inspect: anonymous/user/moderator/admin matrix against every route; deny-by-default middleware; no client-controlled `role` accepted; server-side checks in both route and service layer; privilege escalation paths (e.g., profile update → role field) blocked.

### 14. Admin panel hardening
Inspect all 10 items in `auth-and-admin-hardening.md`: separate origin/noindex, MFA + step-up, dedicated admin accounts, IP/VPN restriction, separate short-lived cookie, CSRF, immutable audit log, no defaults, WAF/rate limit, access review. Verify non-admin cannot reach admin routes directly by URL/API.

### 15. Account enumeration resistance
Inspect: login, forgot-password, signup, resend-verification return uniform messages and similar timing for existing vs non-existing accounts; no "email not found"; no public user-existence oracle via registration error or password reset.

### 16. Password reset & email verification flow
Inspect: reset token CSPRNG, stored hashed, single-use, short TTL (~15 min), invalidates existing sessions, bound to the specific user/email, rate limited; email change requires re-auth + verification to old and new address; verification tokens single-use.

### 17. Brute-force / credential-stuffing defenses
Inspect: rate limits per IP + per account + per ASN on login, MFA, reset, OTP and API endpoints; escalating backoff/CAPTCHA/Turnstile; breached-password screening; anomaly alerts for distributed low-and-slow attempts; no unlimited OTP requests.

### 18. Server-side input validation & schemas
Inspect: every endpoint validates body/query/params/headers with schema (Zod/Joi/Pydantic/FluentValidation), allowlists enums, enforces length/size/type, rejects unknown fields where safe, canonicalises numbers/booleans; client validation is UX only.

### 19. SQL / NoSQL injection
Inspect: all queries use parameterisation/prepared statements or safe ORM (no string interpolation of user input into SQL/ Cypher/ LDAP/ Mongo filters); deny operator keys (`$ne`, `$where`) from user JSON; least-privilege DB account; WAF/SAST + in-scope fuzz.

### 20. XSS & CSRF
Inspect: context-aware output encoding; HTML sanitised with DOMPurify where rich text is allowed; no dangerous DOM sinks (`innerHTML`, `dangerouslySetInnerHTML`, `eval`, `new Function`) with user data; CSP; CSRF tokens + SameSite + Origin check on all state-changing requests.

### 21. Command / template / deserialization injection
Inspect: no user input into shell (`exec`, `system`, `child_process.exec`); use argv array (`execFile`/`spawn` without shell); avoid untrusted native deserialisation/pickle/Java `ObjectInputStream`/`unserialize`; disable XML external entities (XXE); sandbox template engines.

### 22. Unsafe file upload
Inspect: MIME **and** magic-byte validation, extension allowlist, size cap, random filename, stored outside webroot or private bucket, served with `Content-Disposition: attachment` + `X-Content-Type-Options: nosniff` + separate origin, AV/archive-bomb checks, no execution permission, per-user quota.

### 23. Path traversal & directory listing
Inspect: file download/read endpoints resolve canonical path and assert it stays inside allowed base dir; reject `..`, encoded traversal, null bytes, symlink escapes; directory listing disabled on web server and object storage.

### 24. API rate limiting, quotas & payload caps
Inspect: per-user/per-IP/per-key limits on all APIs (including public ones), `429` + `Retry-After`, body size limit, pagination caps (max `limit`), query complexity/timeouts, expensive endpoints throttled harder, resource quotas per tenant.

### 25. Webhook signature & replay protection
Inspect: HMAC signature verified with constant-time compare using provider secret, timestamp tolerance (e.g., 5 min), event-ID/nonce dedupe, idempotent handlers, TLS, secret rotation support; never trust unsigned payload fields (e.g., `amount`).

### 26. GraphQL / REST schema exposure & mass assignment
Inspect: prod introspection disabled (or auth-only), depth/complexity limits, field-level authz, DTO allowlists preventing mass assignment (`isAdmin`, `balance`, `tenantId`), batching limits, no diagnostic/debug endpoints (`/actuator`, `/debug`, `/graphiql`) public.

### 27. Multi-tenant isolation
Inspect: tenant context derived from authenticated session (not request param), every query filtered by tenant, background jobs/caches/queues/websockets include tenant scoping, cross-tenant tests on all resources (including exports, search, file URLs), no shared mutable global keys without tenant prefix.

### 28. DB & storage access control (RLS / rules / IAM)
Inspect: RLS enabled on **all** Postgres tables (verify `relrowsecurity`), Firestore/Storage rules default-deny with explicit owner policies, least-privilege DB roles per service, storage policies per bucket/path, no `service_role`/admin credentials in client or broad-scope service accounts, policies unit-tested.

### 29. Public cloud storage & bucket/CORS misconfig
Inspect: S3/GCS/Azure Blob private by default, no public ACLs/policies unless intentional static assets, bucket CORS allowlist, server-side encryption, versioning + Object Lock for logs/backups, no public snapshots/AMIs, CloudTrail/audit logging on.

### 30. CI/CD pipeline secrets & branch protection
Inspect: secrets stored in platform secret store (never in YAML), OIDC for cloud creds, masked logs, protected main branch with required reviews + status checks, pinned action SHAs, no `pull_request_target` with untrusted code + secrets, separate prod deploy approval, dependency review gate.

### 31. IaC & container security
Inspect: Terraform/CloudFormation/Docker/K8s manifests scanned with Checkov/Trivy; containers run non-root, read-only rootfs where possible, minimal base images, no secrets baked into images, resource limits, network policies, secrets via mounted secret store, image scanning in registry.

### 32. Logging, monitoring & alerting
Inspect: security events logged (auth success/fail, MFA, role change, key creation, admin action, access denied, config change), structured with UTC timestamp/user/IP/request ID, PII & secrets redacted, centralised + tamper-resistant, retention meets policy, alerts configured for brute force, admin actions from new IP/geography, secret-detector hits, error spikes.

### 33. Error handling & information disclosure
Inspect: `DEBUG=false`/prod mode, no stack traces, SQL errors, framework version banners (`X-Powered-By` off), internal IPs/paths/secrets in responses, uniform server errors with correlation ID, verbose logs internal-only.

### 34. Backups, recovery & tested restore
Inspect: 3-2-1 rule (3 copies, 2 media, 1 offsite), one immutable/offline copy, encryption + separate key management, backup jobs monitored, retention + deletion policy, **documented and recently tested restore** meeting RPO/RTO, restore of secrets/DB/admin account verified.

### 35. Privacy, PII minimization & compliance
Inspect: only collect required PII, lawful basis/consent, privacy policy accuracy, data retention/deletion workflow, export/deletion endpoints authorised, encryption at rest for PII, cookie consent where required, applicable regulations (GDPR, DPDP Act, CCPA, HIPAA/PCI if relevant), DPA with processors.

### 36. Third-party scripts, SRI & analytics PII
Inspect: inventory all external scripts/CDNs/fonts/widgets, SRI `integrity` + `crossorigin` with pinned versions, CSP allowlist, no secrets/PII/tokens sent to analytics or tag managers, no unreviewed npm/script CDN (e.g., arbitrary `https://cdn...` in HTML), dependency risk accepted.

### 37. SAST / DAST / SCA test coverage
Inspect: automated SAST (Semgrep/CodeQL/Sonar), DAST (ZAP/Nuclei/Burp) against staging, SCA (Trivy/OSV/Dependabot), secret scanning in CI, results triaged (no ignored Critical/High without dated exception), periodic authorized pentest for high-risk apps.

### 38. CSP / DOM / XSS deep review of client sinks
Inspect: CSP actually enforced (report-only alone is not enforcement), specific script/style sources with nonces/hashes, `frame-ancestors` anti-clickjacking, `form-action`, `upgrade-insecure-requests`, review of all `innerHTML`, `dangerouslySetInnerHTML`, `eval`, template literals into DOM, third-party widget permissions.

### 39. Auth / session end-to-end negative testing
Inspect and execute a documented test matrix: expired/tampered/replayed tokens, logout then reuse session, password change then reuse old session, MFA bypass attempt, OAuth `state`/`redirect_uri` manipulation, CSRF on state-changing request, concurrent login/session limits, remember-me token theft, login timing/enumeration. Record results.

### 40. Incident response readiness & key rotation plan
Inspect: written IR runbook (detect → contain → eradicate → recover → lessons), named roles + contact list (hosting, CDN, legal, CERT, forensics), key/credential rotation procedure and inventory of every key + owner, session revocation capability, rollback/release process, breach-notification decision tree, last tabletop/restore drill date.

---

## Report template

```markdown
# Security Audit Report — [Project] — [Date] — [Commit/Build]
Scope: [assets, environments, exclusions]   Authorization: [owner / ticket]
Method: manual review + [tools & versions]

## Summary
Critical: 0 | High: 2 | Medium: 5 | Low: 4 | N/A: 1 (reason below)

## Full 40-Check Matrix
| # | Check | Status | Severity | Evidence | Fix | Verification |
|---|-------|--------|----------|----------|-----|--------------|
| 1 | ... | PASS/FAIL/WARN/N/A | ... | file:line / screenshot / command output | ... | ... |
... (all 40 rows)

## Priority Remediation Plan
1. [Critical/High fix + owner + deadline]
2. ...

## Sign-off
[ ] All Critical & High resolved and retested
[ ] Secrets rotated where exposed
[ ] Next audit scheduled
```
