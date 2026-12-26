# HUNTERX — Closed-Loop AI Cybersecurity & Virtual Patching Platform

> **Built for Sushma Hacks** | Finding vulnerabilities before attackers do—and deploying real-time virtual patches in seconds.

## Overview
Small startups and web teams launch applications every day without dedicated security engineers or expensive Web Application Firewalls (WAFs). Even when teams run vulnerability scanners, there is a dangerous gap between **finding a flaw** and **deploying a code fix**—leaving websites exposed to active attacks.

**HUNTERX** solves this by connecting offensive discovery and defensive protection into one **closed-loop AI platform**:
1. **HUNTER (Ethical AI Vulnerability Scanner):** Verifies website owner authorization, scans web endpoints for common vulnerabilities, translates findings into plain-English remediation guides using **Google Gemini AI**, and generates protective rules.
2. **GUARDIAN (Real-Time WAF):** Monitors live incoming traffic and enforces HUNTER's generated rules immediately—supporting both **Auto-Block Mode** and human-in-the-loop **Admin Approval Mode**.

## Key Features
- **Mandatory Owner Consent:** Requires explicit website owner authorization before executing any security probe.
- **Automated Flaw Detection:** Probes target routes (`/api/target/login`, `/api/target/search`) for SQL Injection, Reflected XSS, and Missing Security Headers.
- **Live External Header Check:** With owner authorization, checks a public HTTP(S) domain using a read-only HEAD request and grades CSP, HSTS, X-Frame-Options, and X-Content-Type-Options.
- **AI Plain-English Fix Reports & `.md` Export:** Uses Google Gemini API (with automatic offline fallback) and exports downloadable audit reports.
- **Dual WAF Protection Modes:** Switch live between **Auto-Block Mode** (`403 Forbidden`) and **Admin Approval Mode** (`202 Held` with **Approve Block** / **Allow Once** controls).
- **Inspectable WAF Rules:** GUARDIAN lists each active HUNTER AI rule with its target endpoint and blocked pattern.
- **Dynamic Security Score & Attack Simulator:** Tracks live security posture (`0–100`) and includes one-click **SQL Injection**, **XSS**, and **Brute-Force** simulation triggers.

## Tech Stack
- **Frontend & Backend:** Next.js (App Router), TypeScript, Tailwind CSS
- **Animations:** GSAP
- **AI Engine:** Google Gemini API (`gemini-2.5-flash` / `gemini-2.0-flash` with offline fallback)

## Run Locally
```bash
git clone https://github.com
cd sushma-hacks
npm install
npm run dev
```
Open `http://localhost:3000` in your browser. *(Optional: add `GEMINI_API_KEY=your_key` inside `.env.local` for live AI summaries).*

## Ethical Disclaimer
HUNTERX is designed strictly for authorized security testing and defensive protection. Never scan or test systems without explicit owner permission.
