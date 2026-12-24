# Worked Examples & References

## Example 1 — Next.js + Supabase SaaS (secure by default)

**Structure**
```
.env.local (gitignored, dev only):      NEXT_PUBLIC_SUPABASE_URL, NEXT_PUBLIC_SUPABASE_ANON_KEY
Hosting env (server-only, prod):        SUPABASE_SERVICE_ROLE_KEY, OPENAI_API_KEY, STRIPE_SECRET_KEY, STRIPE_WEBHOOK_SECRET
```

**Server-side check (every protected route / Server Component / Route Handler):**
```ts
import { createServerClient } from "@supabase/ssr";
import { cookies } from "next/headers";

export async function requireUser() {
  const supabase = createServerClient(
    process.env.NEXT_PUBLIC_SUPABASE_URL!,
    process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!,
    { cookies: { getAll: () => cookies().getAll() } }
  );
  const { data: { user } } = await supabase.auth.getUser(); // verifies with IdP, not just cookie presence
  if (!user) throw new Error("UNAUTHORIZED");
  return { supabase, user }; // supabase calls run with RLS using the user's JWT
}
```
**Server-side AI proxy** = the `/api/ai` example in `secret-hiding-by-stack.md` (calls `requireUser()` → rate limit → `OPENAI_API_KEY` server-only).
**Database**: RLS on every table (`auth.uid() = user_id`), `service_role` used only in a separate webhook/cron Edge Function with signature verification.
**Admin**: `admin.example.com` on separate deployment behind Cloudflare Access + Supabase `admin` claim + MFA + audit table.
**Result of 40-check**: #1 PASS (gitleaks), #2 PASS (no `sk_` in `.next/static`), #12 PASS (two-user IDOR test), #28 PASS (all `relrowsecurity = true`).

## Example 2 — React/Vite + Firebase

- `.env` contains only `VITE_FIREBASE_API_KEY`, `VITE_FIREBASE_AUTH_DOMAIN`, `VITE_FIREBASE_PROJECT_ID`, `VITE_FIREBASE_APP_ID` — all publishable.
- Firestore rules default-deny; owner-only user docs; field allowlists; App Check enabled; Cloud Functions hold any private keys and run `admin.initializeApp()` server-side.
- Auth: `onAuthStateChanged` for UI only; every Firestore read governed by rules; Cloud Function verifies `req.auth` via `runWith({ enforceAppCheck: true })` + callable auth context.
- Admin: separate `admin` project/origin or custom claims + MFA + IP allowlist (Firebase Hosting / Cloudflare Access).

## Example 3 — Static HTML + third-party API (before/after)

See `secret-hiding-by-stack.md` §1. Summary: before = `sk-...` in `<script>` (Critical FAIL on checks #1/#2); after = relative `fetch("/api/...")` to a serverless function with server env + user session + rate limit (PASS).

## Example 4 — DevTools verification walkthrough

1. `npm run build && npm run start` (production build, not dev server).
2. Chrome → F12 → Network → reload → filter `JS`, `Doc`, `Fetch` → search all responses for your secret prefix.
3. Console: `Object.keys(localStorage)`, `document.documentElement.outerHTML.includes("sk-")`, `performance.getEntriesByType("resource").map(e=>e.name).filter(n=>n.endsWith(".map"))`.
4. Application → Cookies → confirm `HttpOnly` ✔, `Secure` ✔, `SameSite=Lax/Strict`.
5. Terminal: `gitleaks detect --source . --verbose`, `npx zap-baseline.py -t https://staging.example.com`, `trivy fs .`, `checkov -d .`.
6. Two-user API test: log in as user A and B; request `/api/orders/<B's id>` with A's cookie → expect 403/404.

## Example 5 — Leaked key incident (step-by-step)

Minute 0–5: revoke/rotate key at provider (before deleting anything). Minute 5–15: review provider audit logs for unauthorised usage/spend; block abused resources. Minute 15–60: `git-filter-repo --replace-text replacements.txt --force` (or BFG), force-push, purge CDN/build caches, revoke old sessions if user data exposed. Day 1: add `gitleaks protect --staged` pre-commit + CI gate, write postmortem, check notification obligations. Verify: old key returns 401, gitleaks clean, new scoped key works.

## Example 6 — Sample 40-check report excerpt

```markdown
| # | Check | Status | Severity | Evidence | Fix | Verification |
|---|-------|--------|----------|----------|-----|--------------|
| 1 | Hardcoded secrets | PASS | — | gitleaks detect: 0 findings; .gitignore has .env, *.pem | — | — |
| 2 | Client exposure | FAIL | Critical | dist/assets/main.js:1421 contains `sk-proj-...` | Move OpenAI call to /api/ai with server env; rotate key | Rebuild, grep dist/, re-run DevTools |
| 7 | Security headers | WARN | Medium | CSP present but has `unsafe-inline`; missing Permissions-Policy | Use nonce-based CSP; add header in Next config | `curl -I` shows strict CSP + Permissions-Policy |
| 12 | IDOR | FAIL | High | User A GET /api/invoices/42 (owned by B) → 200 with B's data | Scope query by auth.uid()/tenant_id | Two-user test → 404 |
| 14 | Admin panel | WARN | High | /admin reachable publicly with MFA only | Move to admin.example.com + Cloudflare Access + audit log | Direct request without Access → 403 |
| 28 | RLS | PASS | — | pg_tables: all 14 tables relrowsecurity=true; policy tests pass | — | — |
```

## 7. References

| Topic | Link |
|-------|------|
| OWASP Top 10 / API Top 10 / ASVS / Cheat Sheets | owasp.org |
| MDN Web Security (CSP, CORS, COOP/COEP, SRI, secure cookies) | developer.mozilla.org/en-US/docs/Web/Security |
| RFC 6749 (OAuth 2.0), RFC 7636 (PKCE), RFC 7519 (JWT), RFC 6265bis (Cookies) | rfc-editor.org |
| WebAuthn / Passkeys | w3c.github.io/webauthn, passkeys.dev |
| Firebase Security Rules & App Check | firebase.google.com/docs/rules, firebase.google.com/docs/app-check |
| Supabase RLS, Auth, Storage policies | supabase.com/docs/guides/auth/row-level-security, supabase.com/docs/guides/storage/security/access-control |
| Stripe webhook signatures & publishable/secret keys | docs.stripe.com/webhooks/signature, docs.stripe.com/keys |
| Cloudflare WAF / Rate limiting / Turnstile | developers.cloudflare.com |
| Gitleaks / TruffleHog / ZAP / Trivy / Checkov / Semgrep | official GitHub repos / docs sites |
| NIST SSDF / CIS Controls / OWASP SAMM | nist.gov, cisecurity.org, owasp.org/www-project-samm |
| Secret management best practices | hashicorp.com/blog, infisical.com/docs, 12factor.net/config |
