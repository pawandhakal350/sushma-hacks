# HUNTERX — Closed-Loop AI Web Security & Virtual Patching

> **Built for Sushma Hacks** — Detect web vulnerabilities ethically, validate findings, and deploy real-time WAF virtual patches in seconds.

## Why HUNTERX?

Early-stage teams ship web apps daily without dedicated security engineers or enterprise firewalls. Traditional scanners leave a dangerous window between **discovering a flaw** and **shipping a code fix**. **HUNTERX** closes that gap by uniting offensive scanning and defensive traffic filtering in a single closed-loop command center.

## Architecture Flow

1. **Authorization & Scope Guardrail:** Enforces explicit domain-owner permission before any probe runs.
2. **HUNTER Vulnerability Scanner:** Audits local application routes for injection and XSS vectors, plus SSRF-safe read-only header grading on public domains.
3. **Gemini AI Intelligence:** Converts raw technical findings into plain-English risk summaries, remediation steps, and exportable Markdown reports.
4. **GUARDIAN Real-Time WAF:** Deploys protective regex rules immediately across **Auto-Block** (`403`) and **Admin Approval** (`202` human-in-the-loop) modes, backed by an interactive **Attack Simulator** and live **Security Score**.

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

Visit `http://localhost:3000`. To enable live AI analysis, add your Gemini API key to `.env.local`. Admin sign-in is available at `/login`; the password is exchanged for an HttpOnly session cookie and is not stored in browser storage. Target login credentials are not persisted or sent to Gemini. Sessions last eight hours by default, or seven days when “Keep me signed in” is selected. Session metadata and recent successful sign-ins are stored in `data/hunterx-state.json` and shown in Settings. Local development defaults to `hunterx-admin` when `HUNTERX_ADMIN_PASSWORD` is empty or unset. Set a unique strong value before exposing the app or deploying it; production rejects the development default. Live scan probes originate from the server at `HUNTERX_SCAN_BASE_URL`, which defaults to `http://localhost:3000`.

## Ethical Use Notice

HUNTERX is built exclusively for authorized defensive testing. Never probe domains without verifiable owner permission.
