# Hackprot

> **Ship Secure Apps: Secret Hiding, Auth Hardening & a Mandatory 40-Check Security Audit for AI Agents**

[![Skill](https://img.shields.io/badge/type-AI%20Agent%20Skill-4A6278?style=flat-square)](https://github.com/NebulixLabs/Hackprot)
[![Checks](https://img.shields.io/badge/security%20checks-40%20mandatory-1D1D1B?style=flat-square)](#the-40-security-checks)
[![License](https://img.shields.io/badge/license-MIT-B85C3A?style=flat-square)](LICENSE)
[![Hub](https://img.shields.io/badge/live-AI%20Agent%20Skills%20Hub-F6F4EF?style=flat-square)](https://ai-agent-skills-hub.vercel.app)

---

## Why Hackprot?

Most leaked API keys, IDOR bugs, and exposed admin panels are not advanced attacks — they are **missing basics**. Hackprot gives any AI coding agent a concrete, repeatable process to secure **any website, API, or full-stack project**: where every secret belongs, how to configure auth and admin access, which free or paid provider to choose, and a **40-type security check it must run in full** before calling a project secure.

**Golden rule:** anything delivered to the browser (HTML, JS, CSS, source maps, `.env` with public prefixes, meta tags, comments, `localStorage`) is public. Secrets live server-side; public keys are scoped by server-side rules.

## What's Inside

| Capability | Details |
|------------|---------|
| Secret hiding by stack | Plain HTML/JS, React/Vite, Next.js, Node/Express, FastAPI/Django, PHP/Laravel, Firebase, Supabase, mobile, desktop, CI/CD — before/after code |
| Publishable vs secret keys | Firebase `apiKey`, Supabase `anon`, Stripe `pk_` vs `sk_`, service roles, maps keys, Sentry DSN |
| Auth & sessions | Argon2id/bcrypt, passkeys/WebAuthn, MFA/TOTP, OAuth2 + PKCE, JWT hygiene, HttpOnly/Secure/SameSite cookies, CSRF, revocation |
| Admin panel hardening | 10 mandatory controls: separate origin, MFA + step-up, IP allowlist/VPN, short session, audit log, noindex, WAF |
| UI/UX secret hygiene | No admin links, debug tools, stack traces, source maps, secrets in `data-*`/comments/URLs/analytics; avoid security theater |
| Free vs paid stack | Firebase, Supabase, Auth0, Clerk, Keycloak, Cognito, Auth.js, Better Auth, Vault, Infisical, Doppler, Gitleaks, ZAP, Trivy, Semgrep, Cloudflare |
| **40 mandatory checks** | Full execution guide with commands, pass criteria, fixes, severity, and report template |
| Worked examples | Next.js + Supabase, Vite + Firebase, static site + serverless proxy, DevTools leak walkthrough, leaked-key incident, sample report |

## The 40 Security Checks

Every security review under Hackprot outputs a table with **Status (PASS / FAIL / WARN / N/A), Severity, Evidence, Fix, Verification** for all 40 rows:

1. Hardcoded secrets in source & git history
2. Client bundle / HTML / JS / source maps / browser storage exposure
3. Environment separation & `.env` hygiene
4. Dependency vulnerabilities (SCA)
5. Supply-chain integrity (lockfile, typosquat, SBOM)
6. Transport security (HTTPS, TLS 1.2+, HSTS)
7. Security headers (CSP, nosniff, frame-ancestors, Referrer-Policy, Permissions-Policy)
8. CORS policy
9. Password hashing & MFA strength
10. Session management (flags, expiry, rotation, revocation)
11. JWT / token hygiene
12. Object-level authorization (IDOR / BOLA)
13. Function-level authorization & RBAC
14. Admin panel hardening
15. Account enumeration resistance
16. Password reset & email verification flow
17. Brute-force / credential-stuffing defenses
18. Server-side input validation & schemas
19. SQL / NoSQL injection
20. XSS & CSRF
21. Command / template / deserialization injection
22. Unsafe file upload
23. Path traversal & directory listing
24. API rate limiting, quotas & payload caps
25. Webhook signature & replay protection
26. GraphQL / REST schema exposure & mass assignment
27. Multi-tenant isolation
28. DB & storage access control (RLS / rules / IAM)
29. Public cloud storage & bucket/CORS misconfig
30. CI/CD pipeline secrets & branch protection
31. IaC & container security
32. Logging, monitoring & alerting
33. Error handling & information disclosure
34. Backups, recovery & tested restore
35. Privacy, PII minimization & compliance
36. Third-party scripts, SRI & analytics PII
37. SAST / DAST / SCA test coverage
38. CSP / DOM / XSS deep review of client sinks
39. Auth / session end-to-end negative testing
40. Incident response readiness & key rotation plan

Full per-check commands and pass criteria: [`references/40-security-checks.md`](references/40-security-checks.md).

## Install as an AI Agent Skill

```bash
# macOS / Linux
git clone https://github.com/NebulixLabs/Hackprot.git ~/.claude/skills/Hackprot
```
```powershell
# Windows PowerShell
git clone https://github.com/NebulixLabs/Hackprot.git "$env:USERPROFILE\.claude\skills\Hackprot"
```

For OpenCode, use `.opencode\skills`. To install **all three skills together**, visit the [AI Agent Skills Hub](https://ai-agent-skills-hub.vercel.app) and use the one-command installer.

## Repository Structure

```
Hackprot/
├── SKILL.md                              # Golden rules, workflow, 40-check summary
├── README.md
└── references/
    ├── secret-hiding-by-stack.md         # Before/after code for every stack + DevTools verification
    ├── auth-and-admin-hardening.md       # Passwords, sessions, MFA, OAuth, authz, admin 10/10
    ├── 40-security-checks.md             # Full 40-check execution guide + report template
    ├── tools-and-providers.md            # Free vs paid matrix + auth provider decision tree
    └── examples-and-references.md        # 6 worked examples + official docs links
```

## Example Agent Prompts

- *"Use Hackprot to audit my Next.js + Supabase app and give me all 40 checks with evidence and fixes."*
- *"My React app currently puts an OpenAI key in `VITE_OPENAI_KEY`. Refactor it safely using Hackprot."*
- *"Compare Firebase Auth vs Supabase Auth vs Keycloak for my B2B SaaS, free vs paid."*
- *"Harden my `/admin` panel with the 10 controls from Hackprot and show me the verification steps."*

## Part of the Collection

- [HacksPacks](https://github.com/NebulixLabs/HacksPacks) — ethical hacker mindset, defense & authorized incident response
- [NeutralUi](https://github.com/NebulixLabs/NeutralUi) — UI/UX that does not look AI-generated
- [AI Agent Skills Hub](https://ai-agent-skills-hub.vercel.app) — interactive guide to choose and install all three

## SEO / Discovery Keywords

API key security, hide API keys in JavaScript, Next.js environment variables, Supabase RLS, Firebase Security Rules, web application security checklist, 40 point security audit, admin panel hardening, authentication best practices, OAuth2 PKCE, passkeys WebAuthn, HttpOnly Secure SameSite, rate limiting, CORS CSP headers, secret management, Gitleaks, OWASP ASVS, secure coding for AI agents, free vs paid auth providers

## License

MIT
