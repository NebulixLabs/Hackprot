# Authentication, Authorization & Admin Panel Hardening

## 1. Password & credential storage

- Hash with **Argon2id** (memory-hard; e.g., `argon2` Node/Python libs, `password_hash` PHP with `PASSWORD_ARGON2ID`) or bcrypt (cost >= 12) / scrypt. Never MD5, SHA1, fast SHA256, or reversible encryption.
- Minimum length 12+ (or passphrases), no arbitrary composition rules; block breached passwords (HIBP k-anonymity API or local bloom filter); allow long passwords (don't truncate silently); allow paste and password managers.
- Rate-limit login per account **and** per IP/ASN; progressive backoff; CAPTCHA only after suspicious volume; lockout with safe reset (avoid trivial DoS via account lockout).
- Constant-time comparison for tokens/signatures (`crypto.timingSafeEqual`, `hmac.compare_digest`).

## 2. Sessions & tokens

| Item | Requirement |
|------|-------------|
| Session ID | CSPRNG, >=128 bits, opaque (no embedded user data) |
| Cookie flags | `HttpOnly`, `Secure`, `SameSite=Lax` (Strict for admin), `Path=/`, no sensitive data in cookie value |
| Idle / absolute expiry | e.g., 30 min idle / 7 days absolute; admin 15 min idle |
| Rotation | New session ID on login, privilege elevation, MFA completion; refresh token rotation with reuse detection |
| Revocation | Server-side session store (DB/Redis) so logout, password change, MFA reset, admin kill switch invalidate immediately |
| CSRF | CSRF token (double-submit or synchronizer) + `SameSite` + `Origin`/`Referer` check on POST/PUT/PATCH/DELETE |
| JWT caveats | Short TTL (5–15 min), allowlist `alg` (RS256/EdDSA), verify `iss`, `aud`, `exp`, `nbf`, `kid` against trusted JWKS; maintain revocation/denylist; avoid `localStorage` |

**Why not `localStorage` for tokens**: any XSS on your origin (or a compromised third-party script) can read it and exfiltrate the session. HttpOnly cookies are invisible to JS (still protect against CSRF).

## 3. MFA / passkeys

Priority: **WebAuthn/FIDO2 passkeys** (phishing-resistant) > TOTP authenticator app > email OTP > SMS (last resort, SIM-swap risk) > security questions (avoid).
- Require MFA for all admins and sensitive actions (password/email change, API key creation, payouts, role change).
- Step-up authentication: re-verify MFA within 5 min before high-risk operations even if a session exists.
- WebAuthn: verify `challenge`, `origin`, `rpId`, `userVerification`, sign counter; store public keys only.
- TOTP: 6–8 digits, 30s window, ±1 step, rate limit, store encrypted seed, single-use code consumption.

## 4. OAuth2 / OIDC (correct flow)

- Confidential server apps: Authorization Code + client secret (or private_key_jwt).
- SPAs / mobile / desktop: Authorization Code **+ PKCE** (S256), no client secret in the browser.
- Validate `state` (CSRF) and `nonce` (replay); exact redirect URI allowlist; minimal scopes; verify ID token signature/`iss`/`aud`/`exp` using provider JWKS.
- Account linking: require re-auth + email verification before linking to an existing account; never auto-merge by unverified email.
- Logout: clear local session + end IdP session + revoke token where supported.

## 5. Authorization model (the real security boundary)

1. **Deny by default**: every route/endpoint requires an explicit policy; public routes are an explicit small allowlist.
2. **Two questions per request**: (a) Is the principal allowed to call this *function* (role/permission)? (b) Is the principal allowed to access this *specific object* (ownership/tenant)?
3. **Server-side enforcement**: check in the API handler and again in the data layer (`WHERE id = :id AND tenant_id = :tenant_id`), not just in UI.
4. **Role design**: `anonymous < user < moderator < admin < owner`; no implicit inheritance bugs; separate admin role from user role; avoid `role` in client-editable payloads (mass assignment).
5. **Multi-tenancy**: tenant ID derived from authenticated session, never from client input; test cross-tenant access for every endpoint.
6. **Audit**: log authorization denials (without leaking data) and all admin/privileged actions.

**Two-user test (must pass for every endpoint):**
```
Anonymous → 401
User A requesting User A's object → 200
User A requesting User B's object → 403 or 404 (prefer 404 to avoid existence leak)
User A calling admin endpoint → 403
User A setting role=admin in body → ignored or 400, never escalates
```

## 6. Admin panel hardening checklist (10/10 required)

- [ ] Separate origin/subdomain (`admin.example.com`) or dedicated app; `X-Robots-Tag: noindex, nofollow` + `robots.txt` Disallow (obscurity layer, not the control)
- [ ] SSO/MFA mandatory (passkey/TOTP) + step-up auth for destructive or sensitive actions
- [ ] Dedicated admin accounts only (no daily-use account with admin rights); no shared accounts
- [ ] Network restriction: IP allowlist / VPN / Tailscale / ZTNA / IdP conditional access
- [ ] Separate session cookie name + shorter timeout (15 min idle), `SameSite=Strict`
- [ ] CSRF tokens + `Origin` checks on every state-changing admin route
- [ ] Append-only audit log (actor, action, target, IP, UA, timestamp, before/after) shipped to external SIEM/S3 Object Lock; alert on role creation, key creation, mass deletes, login from new geo
- [ ] No default credentials; first-run forces password + MFA setup; no public signup into admin role
- [ ] WAF + rate limiting on admin paths; no verbose errors/stack traces; no debug endpoints
- [ ] Quarterly access review; revoke stale admins; rotate admin API keys; admin panel covered by 40-check audit

**Custom admin UI extra**: don't render admin nav/routes in the public bundle (separate build/origin), or gate at server render before any HTML is sent; client-side route guards alone are bypassable.

## 7. Provider-specific security notes

### Firebase Auth + Firestore
- Client `apiKey` is public by design; security = **Security Rules** (default deny) + App Check (reCAPTCHA/Play Integrity) to block non-app clients.
- Rules: validate `request.auth`, ownership, field allowlists, data types/sizes; deny unset fields; test with emulator.
- Admin SDK only in Cloud Functions / trusted server; never in browser or mobile bundle.
- Set authorized domains; enable email enumeration protection (Google provides this); enforce password policy and MFA; disable unused sign-in providers.
- Storage rules same rigor as Firestore rules (paths, contentType, size).

### Supabase Auth + Postgres
- `anon` key is public; **RLS must be enabled on every table** (check `pg_tables` for `rowsecurity = false`).
- Never use `service_role` key in browser/Edge Function exposed to clients; use it only in trusted server jobs.
- Policies: `auth.uid() = user_id`, tenant checks, `with check` for inserts/updates; `security definer` functions need `set search_path = ''` and explicit grants; avoid functions that leak data via errors.
- Storage bucket policies (`storage.objects`) explicit; private buckets by default, signed URLs for temporary access.
- Enable email confirmation, secure password redirect allowlist, MFA/TOTP, rate limits at edge; use Auth hooks / custom SMTP for production.

### Auth0 / Clerk / Cognito / Keycloak / Auth.js
- Auth0: tenant settings (MFA, brute-force protection, allowed callbacks/logout URLs, Actions for custom claims, custom domain), free tier limits.
- Clerk: org/RBAC model, MFA, session tokens, use `auth()` server-side; don't trust client `window.Clerk` state for authz.
- Cognito: user pools + App Client without secret for browser, advanced security mode (paid) for threat protection, exact callback URLs, groups → IAM least privilege.
- Keycloak (self-host): realm/client config (confidential vs public + PKCE), fine-grained admin permissions, HTTPS, reverse-proxy headers, regular patching, MFA required for admin console.
- Auth.js / Better Auth: DB adapter, secure cookie attributes, CSRF, server-side `getSession()` checks on every route, email provider rate limiting, Argon2id password hashing.
