# HUNTERX — Closed-Loop AI Web Security & Virtual Patching

> **Built for Sushma Hacks** — Exercise local security controls and review virtual patches against HUNTERX's built-in demo routes.

## Why HUNTERX?

HUNTERX is a local security workflow prototype. Its scan results are seeded demo scenarios, and GUARDIAN applies virtual rules only to the built-in demo routes; neither feature replaces a real scanner or external WAF.

## Architecture Flow

1. **Authentication & Workspace Isolation:** Uses scrypt password hashes, signed sessions, verified email addresses, private per-account workspaces, and explicit owner acknowledgement for read-only public-domain header checks.
2. **HUNTER Local Checks:** Records seeded SQL injection, XSS, and header-control scenarios for the built-in demo routes. It is not a live or external vulnerability scanner.
3. **Gemini AI Intelligence:** Converts raw technical findings into plain-English risk summaries, remediation steps, and exportable Markdown reports.
4. **GUARDIAN Demo Filter:** Applies local regex rules to the built-in login/search handlers in **Auto-Block** (`403`) and **Admin Approval** (`202`) modes. It is not an external WAF deployment.

## Tech Stack

- **Framework:** Next.js (App Router), React, TypeScript
- **Styling & Motion:** Tailwind CSS, GSAP
- **AI Reasoning:** Google Gemini API (with resilient offline fallback)

## Quick Start

```bash
git clone https://github.com/pawandhakal350/sushma-hacks.git
cd sushma-hacks
npm install
cp .env.example .env.local
npm run dev
```

<<<<<<< HEAD
Visit `http://localhost:3000`. To enable live AI analysis, add your Gemini API key to `.env.local`. Admin sign-in is available at `/login`; the password is exchanged for an HttpOnly session cookie and is not stored in browser storage. Target login credentials are not persisted or sent to Gemini. Sessions last eight hours by default, or seven days when “Keep me signed in” is selected. Session metadata and recent successful sign-ins are stored in `data/hunterx-state.json` and shown in Settings. Local development defaults to `hunterx-admin` when `HUNTERX_ADMIN_PASSWORD` is empty or unset. Set a unique strong value before exposing the app or deploying it; production rejects the development default. Live scan probes originate from the server at `HUNTERX_SCAN_BASE_URL`, which defaults to `http://localhost:3000`.
=======
Visit `http://localhost:3000`. The landing page links to sign-in and account creation. Set up Postgres and SMTP before enabling account creation and password recovery.

## Authentication Setup

Account creation and password recovery require a PostgreSQL database and an SMTP service. The application creates its `hx_*` tables at runtime; the database user needs permission to create tables and indexes. Set these values in `.env.local`:

```bash
DATABASE_URL=postgresql://hunterx:change-me@localhost:5432/hunterx
HUNTERX_SESSION_SECRET=<at-least-32-random-bytes>
HUNTERX_APP_URL=https://your-hunterx-domain.example
SMTP_HOST=smtp.your-provider.example
SMTP_PORT=587
SMTP_USER=<smtp-username>
SMTP_PASSWORD=<smtp-password>
SMTP_FROM=HUNTERX <security@your-hunterx-domain.example>
```

Generate the session secret with `openssl rand -hex 32`. `HUNTERX_APP_URL` must be the public HTTPS origin used in verification and reset emails; localhost may use HTTP for development. Restart the server after changing environment values. Account passwords are scrypt-hashed, email-verification and password-reset tokens are stored as hashes and expire after 30 minutes, and session cookies are signed, HttpOnly, SameSite=Strict, and expire after eight hours.

The legacy environment-configured admin remains available as an optional bootstrap account. Generate its hash without echoing the password:

```bash
read -s -p "Bootstrap admin password: " HUNTERX_ADMIN_PASSWORD
printf '\n'
export HUNTERX_ADMIN_PASSWORD
node --input-type=module -e 'import { randomBytes, scryptSync } from "node:crypto"; const salt = randomBytes(16); const hash = scryptSync(process.env.HUNTERX_ADMIN_PASSWORD, salt, 64, { N: 16384, r: 8, p: 1 }); console.log(`scrypt$${salt.toString("hex")}$${hash.toString("hex")}`)'
unset HUNTERX_ADMIN_PASSWORD
```

Set `HUNTERX_ADMIN_USERNAME` and the quoted `HUNTERX_ADMIN_PASSWORD_HASH` in `.env.local` only if you need that bootstrap account. Keep all secrets in a deployment secret manager in production. Rate limiting is process-local and should be moved to shared storage behind a trusted proxy for multi-instance deployments.

## Test

Run the API and security regression suite with `npm test`.

The built-in HUNTER scan still represents the existing local simulator workflow; its seeded findings are not evidence from a live or external scan. GUARDIAN virtual patches apply only to the built-in demo handlers.
>>>>>>> ac20c1a (added ui changes)

## Ethical Use Notice

HUNTERX is intended for authorized defensive testing. The header checker performs a read-only request to a public domain after admin sign-in and an explicit authorization acknowledgement; that acknowledgement does not independently verify ownership.
