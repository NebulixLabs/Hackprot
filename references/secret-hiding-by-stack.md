# Hiding API Keys & Secrets by Stack (With Before/After Code)

## Classification table (decide first)

| Credential | Browser-safe? | Why / required companion control |
|------------|---------------|-----------------------------------|
| Firebase `apiKey`, `authDomain`, `projectId`, `appId` | Yes (publishable identifier) | Firestore/Storage Security Rules + Auth rules; never put service account or DB password in client |
| Supabase `anon` key | Yes (publishable role) | **RLS enabled on every table**, policies tested as anon; never expose `service_role` key |
| Stripe `pk_*` publishable | Yes | Webhook signature verification + server-side order/price validation; never `sk_*` |
| Google Maps browser key | Yes (restricted) | Restrict by HTTP referrer + API + daily quota; separate server key for server calls |
| Sentry public DSN | Yes | Scrub PII/secrets before sending (`beforeSend`) |
| OpenAI / Anthropic / Cohere / Groq API key | **NO** | BFF/edge function proxy + rate limit + quota + user auth |
| Stripe `sk_*`, `whsec_*` | **NO** | Server only + webhook HMAC check |
| Supabase `service_role` | **NO** | Bypasses RLS; server/edge only, rotate if exposed |
| Firebase service account JSON / Admin SDK | **NO** | Server only + secret manager |
| Database URL/password, Redis, SMTP, JWT signing secret | **NO** | Server env or secret manager |
| Cloud access keys (AWS/GCP/Azure) | **NO** | OIDC/short-lived workload identity preferred; never in frontend or repo |

## 1. Plain HTML + JS (static site)

**WRONG (secret is public to anyone who presses F12):**
```html
<script>
const OPENAI_KEY = "sk-live-..."; // EXPOSED — never do this
fetch("https://api.openai.com/v1/chat/completions", {
  headers: { Authorization: `Bearer ${OPENAI_KEY}` }
});
</script>
```

**RIGHT (call your own serverless endpoint):**
```html
<script type="module">
  // Only a relative endpoint — no key in the browser
  const res = await fetch("/api/ai", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "same-origin",
    body: JSON.stringify({ prompt: userInput })
  });
  if (!res.ok) throw new Error("Request failed");
  const data = await res.json();
</script>
```
Server/edge function (`/api/ai`, e.g. Vercel / Netlify / Cloudflare Worker):
```js
export default async function handler(req, res) {
  if (req.method !== "POST") return res.status(405).end();
  const session = await requireUser(req);          // 1. authenticate
  await rateLimit(`ai:${session.uid}`, 20, 60);    // 2. rate limit + quota
  const body = validate(req.body, z.object({ prompt: z.string().max(2000) })); // 3. validate
  const upstream = await fetch("https://api.openai.com/v1/chat/completions", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${process.env.OPENAI_API_KEY}`, // server-only env
      "Content-Type": "application/json"
    },
    body: JSON.stringify({ model: "gpt-4o-mini", messages: [{ role: "user", content: body.prompt }] })
  });
  res.setHeader("Cache-Control", "no-store");
  return res.status(upstream.status).send(await upstream.text());
}
```

## 2. React / Vite (CRA too)

- **Anything starting with `VITE_` or `REACT_APP_` is embedded into the client bundle.** Only publishable values go there.
- `.env` (local) and `.env.local` in `.gitignore`; commit only `.env.example` with placeholder values.
- Put secrets in Vite dev server env? No — if Vite must proxy during dev, use `server.proxy` to a local backend that holds the secret.

```js
// vite.config.js — dev-only proxy, secret stays on the local backend
export default defineConfig({
  server: { proxy: { "/api": { target: "http://localhost:4000", changeOrigin: true } } }
});
```
```js
// .env.example (committed)
VITE_FIREBASE_API_KEY=your-publishable-key
# Server-only (set in hosting dashboard, NEVER with VITE_ prefix):
# OPENAI_API_KEY, STRIPE_SECRET_KEY, DATABASE_URL
```

## 3. Next.js (App Router)

```ts
// app/api/ai/route.ts — runs on the server
import { NextResponse } from "next/server";
import { auth } from "@/lib/auth";
import { ratelimit } from "@/lib/ratelimit";

export async function POST(req: Request) {
  const session = await auth();
  if (!session?.user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  const { success } = await ratelimit.limit(session.user.id);
  if (!success) return NextResponse.json({ error: "Too many requests" }, { status: 429 });
  const { prompt } = await req.json();
  const r = await fetch("https://api.example.com/v1/generate", {
    headers: { Authorization: `Bearer ${process.env.PRIVATE_API_KEY}` }, // server-only
    body: JSON.stringify({ prompt })
  });
  return NextResponse.json(await r.json(), { headers: { "Cache-Control": "no-store" } });
}
```
Rules: `NEXT_PUBLIC_*` only for publishable config; `process.env.X` inside Server Components / Route Handlers / Server Actions stays server-side; disable public source maps (`productionBrowserSourceMaps: false`) and upload them privately to Sentry.

## 4. Node / Express

```js
// .gitignore: node_modules, .env, *.pem, coverage
import "dotenv/config";             // server-side only
import helmet from "helmet";
import cors from "cors";
import rateLimit from "express-rate-limit";
import { z } from "zod";
import { hash, verify } from "argon2";

app.use(helmet({ contentSecurityPolicy: { directives: { defaultSrc: ["'self'"] } } }));
app.use(cors({ origin: ["https://app.example.com"], credentials: true }));
app.use("/api", rateLimit({ windowMs: 60_000, max: 100, standardHeaders: true }));
app.use(express.json({ limit: "100kb" }));

app.post("/api/login", async (req, res) => {
  const parsed = z.object({ email: z.string().email(), password: z.string().min(12).max(200) }).safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: "Invalid credentials" });
  const user = await db.user.findUnique({ where: { email: parsed.data.email } });
  const ok = user && await verify(user.passwordHash, parsed.data.password);
  if (!ok) return res.status(401).json({ error: "Invalid credentials" }); // uniform
  const token = crypto.randomBytes(32).toString("base64url");
  await sessions.create({ tokenHash: sha256(token), userId: user.id, expiresAt: addMin(30) });
  res.cookie("sid", token, { httpOnly: true, secure: true, sameSite: "lax", path: "/", maxAge: 1_800_000 });
  return res.json({ ok: true });
});
```

## 5. Python (FastAPI / Django)

```python
# FastAPI: pydantic-settings loads env from server; never return secrets in responses
from pydantic_settings import BaseSettings
from fastapi import FastAPI, Depends, HTTPException, Request
from slowapi import Limiter
from slowapi.util import get_remote_address

class Settings(BaseSettings):
    openai_api_key: str          # from server env / secret manager
    database_url: str
    class Config:
        env_file = ".env"        # .env is gitignored, lives on server only

settings = Settings()
limiter = Limiter(key_func=get_remote_address)
app = FastAPI(docs_url=None, redoc_url=None)  # disable public API docs in prod

@app.post("/api/ai")
@limiter.limit("20/minute")
async def ai(request: Request, body: AiRequest, user=Depends(require_user)):
    r = await httpx.post("https://api.openai.com/v1/...",
                         headers={"Authorization": f"Bearer {settings.openai_api_key}"},
                         json=body.model_dump())
    return JSONResponse(r.json(), headers={"Cache-Control": "no-store"})
```
Django: `SECRET_KEY`, `DATABASES`, `EMAIL_HOST_PASSWORD` from env/secret store; `DEBUG=False` in prod; `ALLOWED_HOSTS` explicit; `SECURE_SSL_REDIRECT`, `SESSION_COOKIE_SECURE`, `CSRF_COOKIE_SECURE`, `SECURE_HSTS_SECONDS`; never serve `.env`, `settings.py`, or `/.git`.

## 6. PHP / Laravel

- Put `.env` outside the document root (Laravel does this by default); deny web access to `.env`, `.git`, `composer.json`, `storage/` in Nginx/Apache.
- `php artisan config:cache` so config is compiled and env is not read at runtime from web requests.
- Never put API keys in JS; use a controller route + Http::withToken(config('services.x.key')).
- `APP_DEBUG=false`, `APP_ENV=production` in prod.

## 7. Firebase (client config is public — rules are the security)

```js
// OK in browser: publishable config
const firebaseConfig = { apiKey: "...", authDomain: "...", projectId: "...", appId: "..." };
// NEVER in browser: service account JSON, Firestore admin SDK, DB password
```
Firestore rules example (deny by default, owner-only):
```
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /users/{uid} {
      allow read, write: if request.auth != null && request.auth.uid == uid;
    }
    match /posts/{postId} {
      allow read: if true;
      allow create: if request.auth != null
                    && request.resource.data.authorId == request.auth.uid
                    && request.resource.data.keys().hasOnly(['title','body','authorId','createdAt']);
      allow update, delete: if request.auth != null && resource.data.authorId == request.auth.uid;
    }
    match /{document=**} { allow read, write: if false; } // explicit default deny
  }
}
```
Test rules with the Firebase Rules Unit Testing library / emulator before shipping.

## 8. Supabase (anon key is public — RLS is the security)

```sql
-- Enable RLS on EVERY table; anon key bypasses nothing if RLS is on
alter table profiles enable row level security;
create policy "Users read own profile"
  on profiles for select to authenticated using (auth.uid() = id);
create policy "Users update own profile"
  on profiles for update to authenticated using (auth.uid() = id)
  with check (auth.uid() = id);
-- NEVER expose the service_role key in client code; use it only in Edge Functions / server.
```
Verify with two test JWTs (user A / user B) that A cannot read B's rows; also check Storage bucket policies and `security definer` functions (`set search_path = ''`, revoke execute from public where appropriate).

## 9. Mobile / desktop

- Never hardcode keys in APK/IPA/binary (extractable with `strings`/decompilation). Use OS Keychain (iOS), Android Keystore + Play Integrity/App Attest, OS credential store (Windows DPAPI/Credential Manager, macOS Keychain, Linux Secret Service) and a backend proxy.
- Certificate pinning (OKHttp certificatePinner / TrustKit) for high-value apps; plan pin rotation.
- Avoid storing long-lived tokens in plaintext SQLite/SharedPreferences; encrypt with OS-backed keys.

## 10. CI/CD & secret management

- GitHub Actions: repository/organization **Secrets**, OIDC (`permissions: id-token: write`) for AWS/GCP/Azure instead of static keys; never `echo $SECRET`; restrict to protected branches/environments with required reviewers.
- Secret managers: Infisical (OSS/self-host + cloud), HashiCorp Vault (OSS/enterprise), Doppler, AWS/GCP/Azure Secret Managers, 1Password Secrets Automation.
- Pre-commit: `gitleaks protect --staged` via pre-commit framework / Husky + lint-staged; CI gate with `gitleaks detect` + `trufflehog git file://.` + `detect-secrets`.

## 11. Emergency: a secret leaked

1. **Rotate/revoke FIRST** at the provider (old key disabled) — do this before touching git.
2. Check provider logs/usage for abuse (unexpected calls, spend, new resources).
3. Purge from git history (`git-filter-repo` or BFG), force-push (coordinate with team), purge CDN/caches, delete fork copies where possible.
4. Add pre-commit + CI scanning and a regression test.
5. Document timeline, blast radius, and notification obligations.

## 12. Verify nothing leaks in the browser (exact procedure)

1. Open production build in Chrome → DevTools **Network** → inspect every JS/CSS/HTML/JSON response and request header.
2. DevTools **Sources** → search all loaded files for `sk_`, `AIza`, `eyJ`, `password`, `secret`, `service_role`, `Bearer`, your domain/key prefixes.
3. DevTools **Application** → Local Storage, Session Storage, IndexedDB, Cookies: no tokens with secrets, `HttpOnly` flag on session cookies.
4. View page source (`Ctrl+U`) and check `<meta>`, comments, hidden inputs, source map references (`.js.map` must not be publicly downloadable).
5. Run `gitleaks detect --source . --verbose` and `trufflehog git file://. --only-verified` in CI.
6. Automated: `grep -R "sk-" dist/` and `npx @snyk/cli` / `trivy fs .` on build output.
