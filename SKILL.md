---
name: Hackprot
description: "Practical application security implementation: how to add security to any website/app/project, hide API keys and secrets correctly in HTML/JS/any language, harden auth and admin panels, choose free vs paid auth/security tools (Firebase, Supabase, Auth0, Keycloak, Vault, WAF...), avoid leaking secrets through UI/UX, and run a mandatory 40-type security check with evidence, severity, fixes and verification. Use when building, reviewing, or securing a web app, API, admin panel, or full-stack project."
---

# Hackprot

Turn any project into a properly secured one — from the first line of code to a signed-off 40-point audit. Works for static HTML/JS, React/Next.js/Vite, Node/Express, Python, PHP, Java, Go, .NET, mobile, and desktop.

**Golden rule #1**: Everything delivered to a browser (HTML, JS, CSS, WASM, JSON, source maps, `.env` with public prefixes, meta tags, comments, `localStorage`, DOM attributes, console logs) is **public**. A secret placed there is already compromised. There is no "hiding" a secret in client code — only **moving it server-side** or **scoping it so public exposure is harmless**.

**Golden rule #2**: Security by obscurity is never the sole control, but UI/UX hygiene still matters — never expose admin links, debug panels, stack traces, internal IDs as security, or sensitive data in public copy.

**Golden rule #3**: Authorization is enforced **on the server, on every request, for every object**. Hiding a button is UX, not security.

## 1. Workflow (follow in order)

1. **Inventory** — list frontend, backend, APIs, DBs, storage buckets, auth provider, third-party keys, CI/CD, hosting, domains, admin surfaces.
2. **Classify every key** — Secret (server-only, rotate if exposed) vs Publishable/Scoped (browser-safe only with restrictions). See `references/secret-hiding-by-stack.md`.
3. **Threat-model** — assets, trust boundaries, roles (anonymous / user / admin / service), top 3 abuse paths.
4. **Implement controls** — secrets, transport, auth/sessions, authz, input validation, rate limits, headers, logging (sections 2–5).
5. **Run all 40 security checks** (section 6 + `references/40-security-checks.md`) and produce the standard report table. Never skip a check; mark `N/A` with a reason only when truly not applicable.
6. **Fix by severity** (Critical → High → Medium → Low), retest each fix, re-run the full 40 on major releases.
7. **Hand over** a signed-off report with evidence, config diffs, and a rotation/incident runbook.

## 2. Hiding API keys & secrets properly

### Decision tree
```
Does the browser/frontend need this credential?
├── NO  → Put it in server-side env vars or a secret manager (server/component/edge function only).
│          Never prefix it for client exposure. Never commit .env (only .env.example).
└── YES → Is it truly publishable + restrictable?
          ├── Firebase apiKey, Stripe pk_*, Google Maps browser key, public Sentry DSN,
          │   Supabase anon key → OK in client, BUT enforce Security Rules / RLS /
          │   HTTP-referrer + API + quota restrictions. Treat as an identifier, not a secret.
          └── Private/secret key (sk_*, service_role, DB password, OpenAI/Anthropic key,
              JWT signing secret, SMTP password) → NEVER in client.
              Route browser request → your backend/edge function (BFF) → third-party API.
```

### The 6 legitimate "hiding" mechanisms
1. **Backend proxy / BFF**: `POST /api/ai` on your server calls OpenAI with `OPENAI_API_KEY`; browser only sees `/api/ai` (protected by your session + rate limit + quota).
2. **Server-only env / secret manager**: Vercel/Netlify/Render/Fly env vars (uncheck client exposure), AWS Secrets Manager, GCP Secret Manager, Azure Key Vault, HashiCorp Vault, Infisical, Doppler, 1Password Secrets Automation.
3. **Edge/serverless functions**: Cloudflare Workers, Vercel Functions, Supabase Edge Functions, Firebase Cloud Functions. Verify the runtime really is server-side.
4. **Scoped publishable keys + server-side rules**: Firestore Security Rules, Supabase RLS, Stripe restricted keys, referrer/API-restricted Google keys.
5. **Short-lived tokens / OIDC**: AWS STS / GitHub OIDC in CI/CD, workload identity instead of long-lived access keys; signed upload URLs instead of exposing storage secrets.
6. **Secret hygiene pipeline**: `.gitignore` (`.env`, `*.pem`, `service-account.json`), pre-commit `gitleaks protect`, CI secret scanning, `.env.example` with placeholders, immediate **rotate-then-remove** if leaked (deleting from git is not enough).

### Framework traps ( memorize )
| Stack | Public (do NOT put secrets) | Server-only (safe) |
|-------|-----------------------------|--------------------|
| Next.js | `NEXT_PUBLIC_*` | `process.env.*` in Server Components, Route Handlers, Server Actions, middleware (run on edge/server only) |
| Vite / CRA / plain JS | `VITE_*`, `REACT_APP_*` (bundled into JS!) | Server/edge proxy only |
| Nuxt / SvelteKit / Astro | `NUXT_PUBLIC_*`, `VITE_*` / `$env/dynamic/public` | `$env/dynamic/private`, server endpoints |
| Django / Flask / FastAPI | — | `os.environ` / settings / secret manager; never debug in prod |
| Express / Nest | — | `process.env`, config module; exclude from `public/` |
| PHP / Laravel | — | `.env` outside webroot, `config()`, `php artisan config:cache`, no `.git`/`.env` reachable |
| Mobile / desktop | bundled strings, plist, manifest | iOS Keychain, Android Keystore, OS keyring/DPAPI, backend proxy, cert pinning |

Full code examples per stack + "how to verify with Chrome DevTools": `references/secret-hiding-by-stack.md`.

## 3. Authentication, authorization & admin panels

### Auth essentials
- Password hashing: **Argon2id** (preferred) or bcrypt/scrypt with proper cost; never MD5/SHA1/SHA256 for passwords; never custom crypto.
- Sessions: random >=128-bit tokens, `HttpOnly; Secure; SameSite=Lax` (or `Strict` for admin), server-side storage with idle + absolute expiry, rotation on login/privilege change, global revocation on logout/password change.
- Prefer **passkeys / WebAuthn (FIDO2)** > TOTP authenticator > SMS (phishable). MFA mandatory for admins.
- OAuth2/OIDC: Authorization Code + **PKCE** for SPAs/mobile; validate `state`, `iss`, `aud`, `exp`, `nonce`; allowlist redirect URIs.
- JWT: only if needed; short access TTL (5–15 min), rotating refresh tokens, asymmetric RS256/EdDSA, algorithm allowlist, revocation mechanism, **do not store in `localStorage`** (use HttpOnly cookie or in-memory + refresh cookie).
- Login/reset: uniform error messages ("Invalid email or password"), rate limit + escalating backoff, breached-password check, email verification, single-use reset tokens with ~15 min TTL stored hashed, invalidate sessions on reset, TOTP re-entry for sensitive changes.
- Authorization: deny by default; check **both role and object ownership** on every endpoint (`WHERE id = $1 AND owner_id = $current_user`); centralize in middleware/policy; test with two users.

### Admin panel hardening (do all, not just one)
1. Separate origin or subdomain (`admin.example.com`) or non-indexed path; `X-Robots-Tag: noindex, nofollow`, disallow in `robots.txt` (obscurity layer only).
2. Mandatory **MFA (passkey/TOTP)** + step-up re-auth for destructive actions.
3. Role separation: admin role never reused by daily accounts; no shared admin accounts.
4. IP allowlist / VPN / Tailscale / ZTNA or SSO conditional access for admin entry.
5. Separate session cookie name/scope and shorter idle timeout (15–30 min).
6. CSRF protection on every state-changing admin action + `SameSite=Strict`.
7. Full **audit log**: who, what, when, IP, before/after, immutable/append-only, shipped off-host, alerts on privilege changes.
8. No admin credentials in source, no default passwords, no public registration into admin role, no mass-assignment of `role`.
9. Admin endpoints rate-limited, monitored, and covered by WAF; feature flags are **not** an authorization boundary.
10. Regular access review + removal of stale admins.

Provider decision matrix (Firebase vs Supabase vs others, free vs paid): `references/tools-and-providers.md`; deep configs: `references/auth-and-admin-hardening.md`.

## 4. UI/UX secret hygiene (what "hiding in UI/UX" really means)

Never rely on hiding UI to protect data. Do these instead:
- **No admin link in public nav/footer**, no debug/dev toolbar or verbose console output in production (`console.log` of tokens/user objects), no stack traces or SQL errors in the UI.
- **Generic error copy** for auth ("Invalid credentials") — no "this email is not registered" / "wrong password" (user enumeration). Uniform response timing where feasible.
- **No secrets in HTML**: `<meta>`, data-attributes (`data-api-key`), hidden inputs, comments, inline scripts, `<script src>` with signed URLs, JSON blobs, source maps published publicly. Turn off `productionBrowserSourceMaps` / upload source maps privately to Sentry.
- **No secrets in browser storage**: `localStorage`, `sessionStorage`, IndexedDB, unencrypted cookies, URL query strings (leak via Referer, history, proxies).
- **No sensitive PII in analytics / error trackers / logs**; scrub before sending.
- **SRI (`integrity` + `crossorigin`)** on third-party CDN scripts + strict CSP allowlist; pin third-party script versions.
- **Opaque IDs** (UUID/ULID) reduce casual enumeration, but server-side authz is still mandatory.
- **Avoid security theater**: disabling right-click / view-source / devtools does not protect anything and hurts UX — don't do it.
- **Data minimization in UI**: don't render fields the user has no right to see (but enforce the same rule server-side in the API response).

## 5. Core implementation baseline (copy into every project)

- **Transport**: HTTPS everywhere, TLS 1.2+/1.3, HSTS (`max-age=31536000; includeSubDomains; preload`), no mixed content, auto-renew certs.
- **Headers** (via Helmet / Nginx / Cloudflare): `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY` or CSP `frame-ancestors`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy`, `Cache-Control: no-store` on auth/admin/API responses.
- **CORS**: explicit origin allowlist, never `*` with credentials, validate `Origin` on state-changing requests.
- **Input**: server-side schema validation (Zod / Joi / Pydantic / FluentValidation), allowlists, max payload sizes; output encoding per context; parameterized queries/ORM only.
- **API**: per-IP/per-user rate limiting, quotas, idempotency keys on payments, HMAC + timestamp + nonce on webhooks, SSRF allowlists, upload magic-byte validation + isolated storage.
- **Data**: encrypt sensitive data at rest, least-privilege DB roles, RLS/policies on every table/bucket, 3-2-1 encrypted backups with tested restore.
- **CI/CD**: branch protection, required reviews, secret scanning, lockfiles, pin actions by SHA, OIDC instead of static cloud keys, SBOM + SCA.
- **Logs**: structured security events (login, logout, MFA, role change, admin action, key use) with PII redaction, central collection, retention, alerts.

## 6. Mandatory 40-type security check

**The AI must run every one of the 40 checks below on every security review**, producing this table (no skipped rows; `N/A` needs a reason):

`| # | Check | Status (PASS/FAIL/WARN/N/A) | Severity | Evidence | Fix | Verification |`

| # | Check | # | Check |
|---|-------|---|-------|
| 1 | Hardcoded secrets in source & git history | 21 | Command / template / deserialization injection |
| 2 | Client bundle, HTML/JS/CSS, source maps, browser storage exposure | 22 | Unsafe file upload |
| 3 | Environment separation & `.env` ignored | 23 | Path traversal & directory listing |
| 4 | Dependency vulnerabilities (SCA) | 24 | API rate limiting, quotas, payload caps |
| 5 | Supply-chain integrity (lockfile, typosquat, SBOM) | 25 | Webhook signature & replay protection |
| 6 | Transport security (HTTPS, TLS 1.2+, HSTS, mixed content) | 26 | GraphQL/REST schema exposure & mass assignment |
| 7 | Security headers (CSP, nosniff, frame-ancestors, Referrer-Policy, Permissions-Policy) | 27 | Multi-tenant / tenant isolation |
| 8 | CORS policy | 28 | DB & storage access control (RLS / rules / IAM) |
| 9 | Password hashing & MFA strength | 29 | Public cloud storage & bucket/CORS misconfig |
| 10 | Session management (flags, expiry, rotation, revocation) | 30 | CI/CD pipeline secrets & branch protection |
| 11 | JWT / token hygiene | 31 | IaC & container security |
| 12 | Object-level authorization (IDOR / BOLA) | 32 | Logging, monitoring & alerting |
| 13 | Function-level authorization & RBAC | 33 | Error handling & information disclosure |
| 14 | Admin panel hardening | 34 | Backups, recovery & tested restore |
| 15 | Account enumeration resistance | 35 | Privacy, PII minimization & compliance |
| 16 | Password reset & email verification flow | 36 | Third-party scripts, SRI & analytics PII |
| 17 | Brute-force / credential-stuffing defenses | 37 | SAST / DAST / SCA test coverage |
| 18 | Server-side input validation & schemas | 38 | CSP/DOM/XSS deep review of client sinks |
| 19 | SQL / NoSQL injection | 39 | Auth/session end-to-end negative testing |
| 20 | XSS & CSRF | 40 | Incident response readiness & key rotation plan |

Full per-check detail (what to inspect, commands/tools, pass criteria, exact fixes): `references/40-security-checks.md`.

Severity scale: **Critical** = public secret/RCE/auth bypass/data breach; **High** = IDOR, missing MFA on admin, injection, public storage; **Medium** = missing headers, weak rate limits, verbose errors; **Low** = minor hardening/hygiene.

## 7. Free vs paid tools & providers

See `references/tools-and-providers.md` for the full matrix and the "which auth provider should I use?" decision tree. Short list:
- **Free/OSS**: Gitleaks, TruffleHog, detect-secrets, Semgrep, OWASP ZAP, Nuclei, Trivy, OSV-Scanner, Checkov, Burp Community, Supabase free tier, Firebase Spark, Keycloak, Auth.js, Better Auth, PocketBase, Appwrite, Infisical OSS, HashiCorp Vault OSS, CrowdSec, Fail2Ban, Cloudflare free, Wazuh, Caddy.
- **Paid/scale**: Burp Pro, Snyk, GitGuardian, SonarQube Enterprise, Invicti/Acunetix, Wiz/Orca, Clerk Pro, Auth0/Okta/Entra ID P2, Doppler/1Password Secrets, Vercel WAF/Cloudflare Pro+, AWS WAF/GuardDuty, Sentry Team, Datadog/Splunk.

## 8. Examples & references

`references/examples-and-references.md` has complete worked examples:
1. Next.js + Supabase (server env only, RLS policies, server-side OpenAI proxy, hardened admin)
2. React/Vite + Firebase (publishable config, Firestore rules, Cloud Function proxy, no secrets in bundle)
3. Plain HTML/JS static site + serverless proxy (before/after code)
4. Node/Express baseline (Helmet, CORS, rate-limit, Argon2id, HttpOnly cookies, Zod)
5. Verifying with DevTools + Gitleaks + ZAP (exact workflow)
6. Leaked key emergency response (rotate → purge → verify)
7. Completed sample 40-check report excerpt
Plus full reference links (OWASP, MDN, RFCs, Firebase/Supabase docs).
