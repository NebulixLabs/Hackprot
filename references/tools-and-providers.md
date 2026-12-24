# Free vs Paid Tools & Provider Decision Matrix

## 1. Auth provider: which one should I use?

| Provider | Free tier | Paid | Best for | Watch out for |
|----------|-----------|------|----------|---------------|
| **Firebase Auth** | Spark: generous MAU, Auth + Firestore/Storage | Blaze pay-as-you-go | Mobile apps, MVPs, Google-stack realtime apps | Security Rules are the security boundary; vendor lock-in; client apiKey is public by design |
| **Supabase Auth** | Free project: 50k MAU, 500MB DB | Pro from ~$25/mo | Postgres fans, full-stack web, open-source/self-host option | **RLS must be enabled everywhere**; service_role key must never leak; free project pauses after inactivity |
| **Auth.js (NextAuth) / Better Auth** | Free OSS | Self-host cost | Next.js / self-owned auth, full control | You own MFA, session revocation, email delivery, password reset security |
| **Keycloak** | Free OSS (self-host) | Support/hosting | Enterprise SSO, self-hosted, on-prem/compliance | Operational burden (patching, HA, DB, reverse proxy) |
| **Auth0** | Free up to ~7k MAU | Essentials/Enterprise | B2B SSO/SAML, enterprise directory integration | MAU pricing grows; configure brute-force/MFA/actions carefully |
| **Clerk** | Free dev/low MAU | Pro usage tiers | React/Next.js drop-in auth + orgs + UI components | Client state is UI only; enforce server authz; vendor dependency |
| **AWS Cognito** | Free tier (LUMA etc.) | Pay per MAU/features | AWS-native apps with IAM integration | Complex config; advanced threat protection costs extra |
| **Microsoft Entra ID B2C / External ID** | Free MAU allowances | P2 / usage | Microsoft ecosystem, B2B/B2C enterprise | Policy complexity |
| **Okta** | Limited dev | Commercial | Large enterprise workforce & CIAM | Cost; integration complexity |
| **PocketBase / Appwrite** | Free OSS / free cloud | Cloud plans | Small/fast backend + auth in one box | Self-hosting ops; verify RLS/rules on every collection |

**Decision shortcuts**
- "Fast MVP with Google/Firestore" → **Firebase Auth + strict Security Rules + App Check**
- "Postgres, RLS, open source, can self-host" → **Supabase**
- "Next.js, want own DB and full control" → **Auth.js / Better Auth**
- "B2B enterprise SSO/SAML" → **Auth0 / Keycloak / Entra ID**
- "Already all-in on AWS" → **Cognito + IAM**
- "Never roll your own crypto; always server-side authz regardless of provider."

## 2. Secret storage & management

| Tool | Free/OSS | Paid | Use |
|------|----------|------|-----|
| Host env vars (Vercel, Netlify, Render, Fly, Railway) | Yes (free tiers) | Paid tiers | Simplest server-side secret storage; mark sensitive, restrict to prod/preview |
| Infisical | OSS self-host + free cloud | Paid teams | Secrets sync across dev/CI/prod, audit logs, rotation |
| HashiCorp Vault | OSS | Enterprise/HCP | Dynamic secrets, PKI, encryption-as-a-service, high-scale |
| Doppler | Free tier | Team/Enterprise | Developer-friendly secret sync + audit |
| AWS/GCP/Azure Secret Manager | Free tier / small usage | Pay per secret/access | Native cloud IAM-bound secrets + automatic rotation |
| 1Password / Bitwarden Secrets Manager | Paid / freemium | Teams | Shared team secrets + developer CLI |
| SOPS + age / sops-secrets | Free OSS | — | Encrypt secrets in Git for IaC repos |

## 3. Security scanning & testing

| Category | Free / OSS | Paid | When to use |
|----------|-----------|------|-------------|
| Secret detection in code | Gitleaks, TruffleHog (OSS), detect-secrets | GitGuardian, GitHub Advanced Security | Pre-commit + CI + historical repo scan |
| SCA (dependency CVEs) | `npm audit`, `pip-audit`, OSV-Scanner, Trivy, Grype, Dependabot | Snyk, Socket.dev, Mend | Every build + PR |
| SAST (static code) | Semgrep (free rules), CodeQL (public repos), SonarQube Community, ESLint security plugins | Snyk Code, SonarQube Enterprise, Checkmarx, Veracode | PR gate |
| DAST (running app) | OWASP ZAP, Nuclei, Burp Community | Burp Pro, Invicti, Acunetix, StackHawk | Staging pipeline + authorized pentest |
| IaC / container | Checkov, Trivy, kube-bench, Hadolint, Falco | Prisma Cloud, Wiz, Aqua, Sysdig | Before deploy + runtime |
| License/provenance | ORT, Syft (SBOM), OSV | FOSSA, Snyk | Supply-chain compliance |
| API testing | Postman, Bruno, HTTPie, curl | Postman Enterprise | Authz/authn negative test matrix |
| Uptime/abuse monitoring | Uptime Kuma, CrowdSec, Fail2Ban | Datadog, Sentry, Cloudflare Pro | Detect & block abuse |

## 4. Edge / WAF / CDN / DDoS

| Tool | Free | Paid | Notes |
|------|------|------|-------|
| Cloudflare | Free plan (WAF managed rules limited, rate limiting, bot fight) | Pro / Business / Enterprise | Best default edge for most sites; Turnstile CAPTCHA free |
| Vercel WAF / Firewall | Limited on Hobby | Pro/Enterprise | Native for Next.js deployments |
| AWS WAF + CloudFront | Pay-as-you-go (no true free) | Usage | Deep AWS integration, rate-based rules, bot control |
| Fastly / Imperva / Akamai | — | Commercial | Enterprise scale / compliance |
| Caddy / Nginx + CrowdSec / Fail2Ban | Free OSS | — | Self-hosted reverse proxy protection |
| Tailscale / WireGuard | Free personal tiers | Team/Enterprise | Private admin access without public exposure |

## 5. Observability & logging

| Tool | Free / OSS | Paid |
|------|-----------|------|
| Sentry | Free tier (error tracking, PII scrubbing via `beforeSend`) | Team/Business |
| Grafana + Loki + Prometheus | OSS self-host | Grafana Cloud |
| Wazuh | OSS | Paid support/cloud |
| OpenTelemetry + Jaeger | OSS | Vendor backends |
| Better Stack / Logtail | Free small tier | Paid |

## 6. Recommended stacks by project type

| Project | Minimum secure stack (mostly free) | Upgrade when scaling |
|---------|------------------------------------|----------------------|
| Static portfolio / landing | Cloudflare free + HTTPS/HSTS + headers + no keys in HTML + SRI | Cloudflare Pro Turnstile/WAF |
| Static SPA + AI/payment API | Vercel/Netlify serverless proxy + Gitleaks + ZAP + scoped publishable keys | Rate-limit/WAF + quota + Sentry |
| SaaS MVP (Next.js) | Supabase (Auth + RLS) or Firebase + server env secrets + Gitleaks/Semgrep/ZAP/Trivy + Cloudflare | Auth0/Clerk + Burp Pro + WAF + SIEM |
| Enterprise B2B | Keycloak/Auth0 SSO + MFA + Vault + OIDC CI + SAST/DAST/SCA gates + WAF + immutable audit logs | MDR/SOC + commercial CSPM/EDR |
| Mobile app | OS Keychain/Keystore + backend proxy + certificate pinning + App Check/Play Integrity | Mobile threat defense |
