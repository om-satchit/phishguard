# 🛡️ PhishGuard — Phishing URL Risk Analyzer

**PS 01 project:** a web application that analyzes URLs, assigns a 0–100 risk score with a risk level, and keeps a persistent per-user scan history behind secure authentication.

## Tech stack

| Layer      | Technology                                  |
|------------|---------------------------------------------|
| Frontend   | React 18 + Vite, React Router               |
| Backend    | Node.js + Express (URL analysis API)        |
| Database   | Supabase (PostgreSQL)                       |
| Auth       | Supabase Auth (email + password, JWT)       |

## Project structure

```
phishguard/
├── client/                  # React dashboard (Phase 1 & 4)
│   ├── src/pages/           # Login, Register, Dashboard
│   ├── src/components/      # RiskResult, HistoryList
│   └── src/lib/             # Supabase client + API wrapper
├── server/                  # Express API (Phase 2 & 3)
│   └── src/
│       ├── analyzer.js      # Heuristic URL analysis engine
│       ├── auth.js          # Supabase JWT verification middleware
│       ├── supabase.js      # Supabase clients (anon + service role)
│       └── index.js         # /api/analyze, /api/history, /api/health
└── supabase/
    └── schema.sql           # Users + URL_Analysis tables, RLS policies
```

## Setup

### 1. Create the Supabase project

1. Go to [supabase.com](https://supabase.com) and create a new project.
2. Open **SQL Editor → New query**, paste the contents of `supabase/schema.sql`, and run it.
   This creates the `users` and `url_analysis` tables with row-level security and a trigger that auto-creates a profile row on signup.
3. In **Authentication → Providers → Email**, disable **"Confirm email"** if you want to log in immediately without checking your inbox (recommended for local development).
4. Copy your keys from **Project Settings → API**.

### 2. Configure environment variables

```bash
cp server/.env.example server/.env
cp client/.env.example client/.env
```

Then paste your **Project URL**, **anon key**, and **service_role key** into both `.env` files.

> ⚠️ The `service_role` key is only ever used server-side. The client only receives the anon key.

### 3. Install and run

```bash
npm run install:all
npm run dev
```

- Dashboard: http://localhost:5173
- API: http://localhost:4000 (health check at `/api/health`)

### 4. Use the app

1. Register an account at `/register`, then log in.
2. Paste a URL on the dashboard and press **Analyze** — you get a risk score, risk level (Low / Medium / High / Critical), the list of triggered findings, and recommendations.
3. Every scan is stored in `url_analysis` and shown under **Analysis history**. Click a history entry to view its full result again, or delete it.
4. Log out securely from the top-right corner.

## How the risk score works

The analyzer (`server/src/analyzer.js`) runs the URL through weighted heuristic checks:

- IP address used as the host (+20)
- Brand impersonation in the domain, e.g. `paypal-secure-login.com` (+22)
- `@` symbol before the real host (+20)
- Punycode / homoglyph domains (+15)
- Plain HTTP (no TLS) (+15)
- Suspicious TLDs (`.tk`, `.zip`, `.xyz`, …) (+12)
- Non-standard port (+10), link shorteners (+10), executable downloads (+12)
- Phishing keywords like *login, verify, urgent* (up to +15)
- Hyphen-heavy or digit-laden domains, deep subdomains, URL encoding, open-redirect parameters, and more

The weights are summed and clamped to **0–100**:

| Score    | Level    |
|----------|----------|
| 0–29     | Low      |
| 30–59    | Medium   |
| 60–84    | High     |
| 85–100   | Critical |

## Security notes (Phase 4)

- All analysis and history routes require a valid Supabase access token (`Authorization: Bearer <token>`), verified server-side against Supabase Auth.
- Scan history is scoped to the authenticated user both in the API (queries filter by `user_id`) and in the database (row-level security policies).
- The API enforces CORS for the dashboard origin and rate-limits requests (60/min).
- Logout revokes the Supabase session; protected routes redirect to `/login` when no session exists.

> Disclaimer: this is a heuristic analyzer built for educational purposes. It does not fetch page content or consult threat-intelligence feeds, so a "Low" score is not a guarantee of safety.
