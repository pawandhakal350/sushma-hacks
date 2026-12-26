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

Visit `http://localhost:3000`. To enable live AI analysis, add your Gemini API key to `.env.local`. Sign in from the dashboard to manage GUARDIAN settings; the password is exchanged for an eight-hour HttpOnly session cookie and is not stored in browser storage. Local development defaults to `hunterx-admin`. Set `HUNTERX_ADMIN_PASSWORD` to a unique strong value before exposing the app or deploying it; production rejects the development default.

## Ethical Use Notice

HUNTERX is built exclusively for authorized defensive testing. Never probe domains without verifiable owner permission.
