"use client";

import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import Link from "next/link";
import Image from "next/image";
import { gsap } from "gsap";
import { useGSAP } from "@gsap/react";
import {
  createExternalHeaderFinding,
  HEADER_REMEDIATIONS,
} from "@/lib/external-header-findings";
import type { V2Config } from "@/lib/v2-config";
import type { AttackKind, Finding, State } from "@/lib/store";

gsap.registerPlugin(useGSAP);

type Tab = "hunter" | "guardian" | "intel";

type HeaderCheckResult = {
  url: string;
  statusCode: number;
  score: { present: number; total: number };
  grade: "A+" | "A" | "B" | "C" | "F";
  headers: { name: string; value: string | null; present: boolean }[];
  missingHeaders: string[];
  poweredBy: string | null;
  insight: { summary: string; source: "gemini" | "static" };
};

function createHeaderRemediationSnippets(missingHeaders: string[]) {
  const rules = missingHeaders.flatMap((name) => {
    const remediation = HEADER_REMEDIATIONS[name];
    return remediation ? [{ name, ...remediation }] : [];
  });
  return {
    nextConfig: [
      'import type { NextConfig } from "next";',
      "",
      "const securityHeaders = [",
      ...rules.map(
        ({ name, value }) =>
          `  { key: ${JSON.stringify(name)}, value: ${JSON.stringify(value)} },`,
      ),
      "];",
      "",
      "const nextConfig: NextConfig = {",
      "  async headers() {",
      '    return [{ source: "/:path*", headers: securityHeaders }];',
      "  },",
      "};",
      "",
      "export default nextConfig;",
    ].join("\n"),
    nginx: rules.map((rule) => rule.nginx).join("\n"),
  };
}

const TABS: { id: Tab; label: string }[] = [
  { id: "hunter", label: "HUNTER Scanner" },
  { id: "guardian", label: "GUARDIAN WAF" },
  { id: "intel", label: "AI Intelligence" },
];

const ATTACKS: { kind: AttackKind; label: string; hint: string }[] = [
  { kind: "sqli", label: "SQL Injection", hint: "Bypass login with ' OR '1'='1" },
  { kind: "xss", label: "XSS", hint: "Reflect a <script> tag in search" },
  { kind: "bruteforce", label: "Brute-Force", hint: "Guess the admin password" },
];

const EMPTY: State = {
  score: 42,
  events: [],
  findings: [],
  mode: "auto",
  pending: [],
  pendingApprovals: [],
  allowedOnce: [],
  scans: [],
  rules: [],
};

export default function CommandCenter() {
  const [state, setState] = useState<State>(EMPTY);
  const [tab, setTab] = useState<Tab>("hunter");
  const [busy, setBusy] = useState<string | null>(null);
  const [toast, setToast] = useState<string | null>(null);
  const [adminAuthenticated, setAdminAuthenticated] = useState(false);
  const [adminLoginOpen, setAdminLoginOpen] = useState(false);
  const [adminAuthBusy, setAdminAuthBusy] = useState(false);
  const [adminAuthChecking, setAdminAuthChecking] = useState(true);
  const [authorized, setAuthorized] = useState(false);
  const [headerUrl, setHeaderUrl] = useState("");
  const [headerResult, setHeaderResult] = useState<HeaderCheckResult | null>(null);
  const [externalHeaderFindings, setExternalHeaderFindings] = useState<Finding[]>([]);
  const [headerError, setHeaderError] = useState<string | null>(null);
  const [headerBusy, setHeaderBusy] = useState(false);
  const displayedInsight = headerResult?.insight ?? state.insight;
  const root = useRef<HTMLDivElement>(null);
  const toastRef = useRef<HTMLDivElement>(null);
  const scoreRingRef = useRef<SVGCircleElement>(null);
  const hasAnimatedTabRef = useRef(false);
  const animatedFindingIds = useRef(new Set<string>());
  const animatedEventIds = useRef(new Set<string>());

  const refresh = useCallback(async () => {
    const res = await fetch("/api/state", { cache: "no-store" });
    const next = (await res.json()) as State;
    setState(next);
    return next;
  }, []);

  useEffect(() => {
    refresh();
  }, [refresh]);

  useEffect(() => {
    let active = true;
    void fetch("/api/admin/session", { cache: "no-store" })
      .then(async (response) => {
        if (!response.ok) throw new Error("Session status request failed.");
        return (await response.json()) as { authenticated: boolean };
      })
      .then(({ authenticated }) => {
        if (active) setAdminAuthenticated(authenticated);
      })
      .catch(() => {
        if (active) setToast("Could not verify the administrator session.");
      })
      .finally(() => {
        if (active) setAdminAuthChecking(false);
      });
    return () => {
      active = false;
    };
  }, []);

  const post = useCallback(
    async (body: Record<string, unknown>) => {
      if (!adminAuthenticated) {
        setAdminLoginOpen(true);
        setToast("Sign in to manage GUARDIAN settings.");
        return;
      }

      const res = await fetch("/api/state", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
      });
      const data = (await res.json()) as State & { error?: string };
      if (!res.ok) {
        if (res.status === 401) {
          setAdminAuthenticated(false);
          setAdminLoginOpen(true);
        }
        setToast(data.error ?? "HUNTERX could not update state.");
        return;
      }
      setState(data);
    },
    [adminAuthenticated],
  );

  const signIn = useCallback(async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const form = event.currentTarget;
    const password = new FormData(form).get("password");
    if (typeof password !== "string" || password.length === 0) {
      setToast("Enter the admin password to sign in.");
      return;
    }
    setAdminAuthBusy(true);
    try {
      const response = await fetch("/api/admin/session", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ password }),
      });
      const data = (await response.json()) as { authenticated?: boolean; error?: string };
      if (!response.ok) {
        setToast(data.error ?? "Admin sign-in failed.");
        return;
      }
      setAdminAuthenticated(data.authenticated === true);
      setAdminLoginOpen(false);
      form.reset();
      setToast("Signed in. The session expires after eight hours.");
    } catch {
      setToast("Could not complete admin sign-in. Please try again.");
    } finally {
      setAdminAuthBusy(false);
    }
  }, []);

  const signOut = useCallback(async () => {
    try {
      const response = await fetch("/api/admin/session", { method: "DELETE" });
      const data = (await response.json()) as { error?: string };
      if (!response.ok) {
        setToast(data.error ?? "Could not end the admin session.");
        return;
      }
      setAdminAuthenticated(false);
      setToast("Signed out.");
    } catch {
      setToast("Could not end the admin session. Please try again.");
    }
  }, []);

  useGSAP(
    () => {
      const isTabChange = hasAnimatedTabRef.current;
      hasAnimatedTabRef.current = true;
      if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;
      gsap.fromTo(
        isTabChange ? ".hx-panel" : ".hx-header, .hx-panel, .hx-sim",
        { y: 10, autoAlpha: 0 },
        {
          y: 0,
          autoAlpha: 1,
          duration: 0.35,
          stagger: 0.06,
          ease: "power3.out",
          clearProps: "transform,opacity,visibility",
        },
      );
    },
    { scope: root, dependencies: [tab], revertOnUpdate: true },
  );

  useGSAP(
    () => {
      if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;
      const illustrations = root.current?.querySelectorAll(".hx-ambient-rings");
      if (illustrations?.length) {
        gsap.to(illustrations, {
          y: -3,
          scale: 1.025,
          opacity: 0.94,
          duration: 2.8,
          ease: "sine.inOut",
          stagger: 0.25,
          repeat: -1,
          yoyo: true,
        });
      }
      const activeDots = root.current?.querySelectorAll(".hx-active-status-dot");
      if (activeDots?.length) {
        gsap.to(activeDots, {
          scale: 1.25,
          opacity: 0.58,
          duration: 1.15,
          ease: "sine.inOut",
          repeat: -1,
          yoyo: true,
          transformOrigin: "center",
        });
      }
    },
    {
      scope: root,
      dependencies: [tab, state.rules.length, state.scans.length, state.findings.length, externalHeaderFindings.length, state.insight, busy],
      revertOnUpdate: true,
    },
  );

  useGSAP(
    () => {
      const selector = tab === "hunter" ? ".hx-finding-item" : tab === "guardian" ? ".hx-event-item" : null;
      if (!selector || !root.current) return;
      const seenIds = tab === "hunter" ? animatedFindingIds.current : animatedEventIds.current;
      const newItems = Array.from(root.current.querySelectorAll<HTMLElement>(selector)).filter((item) => {
        const id = item.dataset.entryId;
        if (!id || seenIds.has(id)) return false;
        seenIds.add(id);
        return true;
      });
      if (newItems.length > 0) {
        gsap.from(newItems, { y: 12, autoAlpha: 0, duration: 0.35, stagger: 0.055, ease: "power2.out" });
      }
    },
    { scope: root, dependencies: [tab, state.findings, externalHeaderFindings, state.events] },
  );

  useEffect(() => {
    if (!toast || !toastRef.current) return;
    gsap.fromTo(
      toastRef.current,
      { y: 14, autoAlpha: 0 },
      { y: 0, autoAlpha: 1, duration: 0.3, ease: "power2.out" },
    );
  }, [toast]);

  useGSAP(
    () => {
      if (!scoreRingRef.current) return;
      const circumference = 113.097;
      gsap.to(scoreRingRef.current, {
        strokeDashoffset: circumference * (1 - state.score / 100),
        duration: 0.8,
        ease: "power3.out",
      });
    },
    { scope: root, dependencies: [state.score], revertOnUpdate: true },
  );

  const launch = useCallback(
    async (kind: AttackKind) => {
      setBusy(kind);
      try {
        if (kind === "sqli") {
          const res = await fetch("/api/target/login", {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ username: "admin' OR '1'='1", password: "x" }),
          });
          const data = await res.json();
          setToast(
            data.pending
              ? "GUARDIAN held the SQL injection for admin approval."
              : data.blocked
                ? "GUARDIAN blocked the SQL injection."
                : "SQL injection succeeded — logged in as admin.",
          );
        } else if (kind === "xss") {
          const res = await fetch(
            "/api/target/search?q=" + encodeURIComponent("<script>alert('xss')</script>"),
          );
          const data = await res.json().catch(() => ({ blocked: false }));
          setToast(
            data.pending
              ? "GUARDIAN held the XSS payload for admin approval."
              : data.blocked
                ? "GUARDIAN blocked the XSS payload."
                : "XSS payload reflected in the search page.",
          );
        } else {
          let held = 0;
          let blocked = 0;
          let rateLimited = 0;
          for (let i = 0; i < 6; i++) {
            const res = await fetch("/api/target/login", {
              method: "POST",
              headers: { "content-type": "application/json" },
              body: JSON.stringify({ username: "admin", password: `guess${i}` }),
            });
            const data = await res.json();
            if (data.pending) held += 1;
            else if (data.blocked) {
              blocked += 1;
              if (res.status === 429) rateLimited += 1;
            }
          }
          setToast(
            held > 0
              ? `GUARDIAN held ${held} brute-force request${held === 1 ? "" : "s"} for admin approval.`
              : rateLimited > 0
                ? `GUARDIAN rate-limited ${rateLimited} brute-force request${rateLimited === 1 ? "" : "s"} with HTTP 429.`
              : blocked > 0
                ? `GUARDIAN blocked ${blocked} brute-force request${blocked === 1 ? "" : "s"}.`
                : "Brute-force sent 6 password guesses — no lockout.",
          );
        }
      } finally {
        const next = await refresh();
        setBusy(null);
        const latest = next.events[0];
        if (latest && !latest.ai) {
          post({ action: "explain-event", eventId: latest.id });
        }
      }
    },
    [post, refresh],
  );

  const runScan = useCallback(async () => {
    setBusy("scan");
    try {
      const settingsResponse = await fetch("/api/v2/settings", { cache: "no-store" });
      if (!settingsResponse.ok) throw new Error("Could not verify the Permission Passport.");
      const settings = (await settingsResponse.json()) as V2Config;
      const requiredPaths = ["/api/target/login", "/api/target/search"];
      if (!settings.passport.active) {
        setToast("Activate the Permission Passport in Settings before running active probes.");
        return;
      }
      if (!settings.passport.ownerHandle.trim() || !settings.passport.consentTokenId.trim()) {
        setToast("Add the owner handle and consent token ID in Settings before scanning.");
        return;
      }
      if (settings.passport.authorizedDomain !== window.location.host) {
        setToast("The current domain does not match the Permission Passport scope.");
        return;
      }
      if (settings.passport.scanMode === "passive") {
        setToast("Switch the Permission Passport to an authorized active scan mode.");
        return;
      }
      if (!requiredPaths.every((path) => settings.passport.allowedRoutePaths.includes(path))) {
        setToast("Allow both built-in target routes in the Permission Passport before scanning.");
        return;
      }
      const login = await fetch("/api/target/login", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ username: "admin' OR '1'='1--", password: "x" }),
        cache: "no-store",
      });
      const collectSearch = async (query: string) => {
        const response = await fetch(`/api/target/search?q=${encodeURIComponent(query)}`, {
          cache: "no-store",
        });
        return {
          status: response.status,
          contentType: response.headers.get("content-type") ?? "",
          headers: Object.fromEntries(
            ["x-frame-options", "x-content-type-options", "content-security-policy"].flatMap((name) => {
              const value = response.headers.get(name);
              return value ? [[name, value]] : [];
            }),
          ),
          body: await response.text(),
        };
      };
      const loginHeaders = Object.fromEntries(
        ["x-frame-options", "x-content-type-options", "content-security-policy"].flatMap((name) => {
          const value = login.headers.get(name);
          return value ? [[name, value]] : [];
        }),
      );
      const [loginBody, scriptSearch, svgSearch] = await Promise.all([
        login.text(),
        collectSearch("<script>alert(1)</script>"),
        collectSearch("<svg onload=alert(1)>"),
      ]);
      await post({
        action: "scan",
        probes: {
          login: {
            status: login.status,
            contentType: login.headers.get("content-type") ?? "",
            headers: loginHeaders,
            body: loginBody,
          },
          scriptSearch,
          svgSearch,
        },
      });
    } catch {
      setToast("HUNTER could not complete its live probes. Check the app connection and try again.");
    } finally {
      setBusy(null);
    }
  }, [post]);

  const checkHeaderUrl = useCallback(async (url: string) => {
    if (!authorized) {
      setHeaderError("Confirm you are authorized to assess this website first.");
      return;
    }
    setHeaderUrl(url);
    setHeaderBusy(true);
    setHeaderError(null);
    setHeaderResult(null);
    try {
      const response = await fetch("/api/hunter/headers", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ url }),
      });
      const data = (await response.json()) as HeaderCheckResult & { error?: string };
      if (!response.ok) {
        setHeaderError(data.error ?? "The header check failed. Verify the URL and try again.");
        return;
      }
      const finding = createExternalHeaderFinding(data);
      setHeaderResult({
        ...data,
        insight: {
          ...data.insight,
          summary: `${finding.plain} ${data.insight.summary}`,
        },
      });
      setExternalHeaderFindings((previous) => [
        finding,
        ...previous.filter((existing) => existing.id !== finding.id),
      ]);
    } catch {
      setHeaderError("Could not read the header-check response. Please try again.");
    } finally {
      setHeaderBusy(false);
    }
  }, [authorized]);

  const checkHeaders = useCallback(async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    await checkHeaderUrl(headerUrl);
  }, [checkHeaderUrl, headerUrl]);

  const headerRemediation = headerResult?.missingHeaders.length
    ? createHeaderRemediationSnippets(headerResult.missingHeaders)
    : null;
  const findings = [...externalHeaderFindings, ...state.findings];

  const exportReport = useCallback(() => {
    const lines = [
      "# HUNTERX Security Report",
      "",
      `Generated: ${new Date().toLocaleString()}`,
      "",
      "## Security Score",
      "",
      `${state.score}/100`,
      "",
      "## Vulnerabilities",
      "",
      ...(findings.length === 0
        ? ["No findings recorded yet."]
        : findings.flatMap((f) => {
            const external = f.id.startsWith("external-header:");
            return [
              `### ${f.title} (${f.severity})`,
              "",
              `- Endpoint: \`${f.endpoint}\``,
              `- What it means: ${f.plain}`,
              `- Fix: ${f.fix}`,
              ...(external
                ? ["- Target: external (advisory only)"]
                : [`- WAF rule: \`${f.rule}\``, `- Pushed to GUARDIAN: ${f.pushed ? "yes" : "no"}`]),
              "",
            ];
          })),
      "## Active WAF Rules",
      "",
      ...(state.rules.length === 0
        ? ["No active rules."]
        : state.rules.map((r) => `- \`${r}\``)),
      "",
    ];

    const blob = new Blob([lines.join("\n")], { type: "text/markdown;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `hunterx-report-${new Date().toISOString().slice(0, 10)}.md`;
    a.click();
    URL.revokeObjectURL(url);
  }, [findings, state]);

  const scoreTone =
    state.score >= 70 ? "var(--ok)" : state.score >= 45 ? "var(--accent)" : "var(--danger)";
  const scanComplete = state.scans.length > 0 || state.findings.length > 0;
  const aiComplete = Boolean(state.insight);
  const guardianComplete = state.rules.length > 0 || state.findings.some((finding) => finding.pushed);
  const activeWorkflowStep = busy === "scan" ? 0 : !scanComplete ? 0 : !aiComplete ? 1 : !guardianComplete ? 2 : -1;
  const isRuleActive = (finding: Finding) =>
    finding.pushed ||
    state.rules.includes(finding.rule) ||
    /mitigated|protected/i.test(finding.title);

  return (
    <div ref={root} className="min-h-screen pb-56 sm:pb-32">
      <header className="hx-header sticky top-0 z-20 border-b border-[var(--line)] bg-[var(--bg)]/90 backdrop-blur">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center gap-4 px-5 py-3">
          <div className="flex items-center gap-2.5">
            <span className="grid h-9 w-9 place-items-center rounded-full bg-[#F3A51A] text-sm font-bold text-[#1a1206] shadow-[0_8px_18px_-10px_rgba(192,126,16,0.65)]">
              H
            </span>
            <div className="leading-tight">
              <div className="text-sm font-semibold tracking-tight">HUNTERX</div>
              <div className="text-[11px] text-[var(--muted)]">Command Center</div>
            </div>
          </div>

          <nav className="flex items-center gap-1" aria-label="Sections">
            {TABS.map((t) => (
              <button
                key={t.id}
                className="tab"
                data-active={tab === t.id}
                onClick={() => setTab(t.id)}
                aria-current={tab === t.id ? "page" : undefined}
              >
                {t.label}
              </button>
            ))}
          </nav>

          <div className="ml-auto flex items-center gap-2 sm:gap-3">
            <Link className="btn" href="/settings">
              Settings
            </Link>
            {adminAuthenticated ? (
              <button className="btn" onClick={signOut}>Sign out</button>
            ) : (
              <button
                className="btn"
                onClick={() => setAdminLoginOpen((open) => !open)}
                aria-controls="admin-sign-in"
                aria-expanded={adminLoginOpen}
                disabled={adminAuthChecking}
              >
                {adminAuthChecking ? "Checking session…" : "Admin sign in"}
              </button>
            )}
            <div className="text-right leading-tight">
              <div className="text-[11px] text-[var(--muted)]">Security Score</div>
            </div>
            <div className="relative h-14 w-14 score-ring" aria-label={`Security Score ${state.score} out of 100`}>
              <svg className="-rotate-90" width="56" height="56" viewBox="0 0 56 56" aria-hidden="true">
                <defs>
                  <linearGradient id="score-gradient" x1="0" y1="0" x2="1" y2="1">
                    <stop offset="0%" stopColor="#F59E0B" />
                    <stop offset="100%" stopColor="#FDE68A" />
                  </linearGradient>
                </defs>
                <circle cx="28" cy="28" r="18" fill="#FFFFFF" stroke="#E6E3DC" strokeWidth="5" />
                <circle
                  ref={scoreRingRef}
                  cx="28"
                  cy="28"
                  r="18"
                  fill="none"
                  stroke="url(#score-gradient)"
                  strokeWidth="5"
                  strokeLinecap="round"
                  strokeDasharray="113.097"
                  strokeDashoffset="113.097"
                />
              </svg>
              <div className="absolute inset-0 grid place-items-center text-center">
                <div className="mono text-sm font-bold leading-none" style={{ color: scoreTone }}>
                  {state.score}
                  <span className="mt-1 block text-[8px] font-medium text-[var(--muted)]">/100</span>
                </div>
              </div>
            </div>
          </div>
        </div>
      </header>

      {adminLoginOpen && (
        <section
          id="admin-sign-in"
          className="mx-auto max-w-6xl px-5 pt-4"
          aria-labelledby="admin-sign-in-title"
        >
          <div className="rounded-xl border border-[var(--line)] bg-white p-4 shadow-sm">
            <div className="flex items-start justify-between gap-3">
              <div>
                <h2 id="admin-sign-in-title" className="text-sm font-semibold">Admin sign in</h2>
                <p className="mt-1 text-xs text-[var(--muted)]">
                  Your password is exchanged for a short-lived, HttpOnly session and is not saved in browser storage.
                </p>
              </div>
              <button
                type="button"
                className="btn"
                onClick={() => setAdminLoginOpen(false)}
                aria-label="Close admin sign-in form"
              >
                Close
              </button>
            </div>
            <form onSubmit={signIn} className="mt-3 flex flex-col gap-2 sm:flex-row">
              <label className="sr-only" htmlFor="admin-sign-in-password">Admin password</label>
              <input
                id="admin-sign-in-password"
                name="password"
                type="password"
                autoComplete="current-password"
                required
                className="min-w-0 flex-1 rounded-full border border-[var(--line)] bg-white px-4 py-2.5 text-sm text-[var(--text)] placeholder:text-[var(--muted)] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--accent)]"
                placeholder="Admin password"
              />
              <button className="btn btn-primary shrink-0" type="submit" disabled={adminAuthBusy}>
                {adminAuthBusy ? "Signing in…" : "Sign in"}
              </button>
            </form>
          </div>
        </section>
      )}

      <main className="mx-auto max-w-6xl px-5 py-6">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
          <div className="workflow-pill" aria-label="Closed-loop workflow: Scan, AI Explain, GUARDIAN Defend">
            {[
              { label: "1. Scan", complete: scanComplete, active: activeWorkflowStep === 0, icon: "scan" },
              { label: "2. AI Explain", complete: aiComplete, active: activeWorkflowStep === 1, icon: "ai" },
              { label: "3. GUARDIAN Defend", complete: guardianComplete, active: activeWorkflowStep === 2, icon: "guardian" },
            ].map((step, index) => (
              <div
                key={step.label}
                className="workflow-step"
                data-active={step.active}
                data-complete={step.complete}
              >
                <span className="workflow-icon-wrap">
                  <svg
                    className="workflow-icon"
                    viewBox="0 0 24 24"
                    fill="none"
                    stroke="currentColor"
                    strokeWidth="1.7"
                    strokeLinecap="round"
                    strokeLinejoin="round"
                    aria-hidden="true"
                  >
                    {step.icon === "scan" ? (
                      <>
                        <circle cx="10.8" cy="10.8" r="6.4" />
                        <path d="m15.5 15.5 4.2 4.2M5 10.8h11.6M10.8 5c1.6 1.7 2.3 3.6 2.3 5.8s-.7 4.1-2.3 5.8" />
                      </>
                    ) : step.icon === "ai" ? (
                      <>
                        <path d="m12 3 1.9 5.3L19 10l-5.1 1.8L12 17l-1.9-5.2L5 10l5.1-1.7L12 3Z" />
                        <path d="m19 15 .9 2.1L22 18l-2.1.8L19 21l-.8-2.2L16 18l2.2-.9L19 15Z" />
                      </>
                    ) : (
                      <path d="M12 3 19 6v5.2c0 4.4-2.8 7.8-7 9.8-4.2-2-7-5.4-7-9.8V6l7-3Z" />
                    )}
                  </svg>
                  {step.complete && (
                    <svg className="workflow-check" viewBox="0 0 16 16" fill="none" aria-hidden="true">
                      <path d="m4 8.2 2.5 2.5L12 5.5" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" />
                    </svg>
                  )}
                </span>
                <span>{step.label}</span>
                {step.active && <span className="hx-active-status-dot" aria-hidden="true" />}
                {index < 2 && <span className="workflow-arrow" aria-hidden="true">→</span>}
              </div>
            ))}
          </div>
          <div className="posture-banner">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
              <path d="M12 3 19 6v5.2c0 4.4-2.8 7.8-7 9.8-4.2-2-7-5.4-7-9.8V6l7-3Z" />
              <path d="m9 12 2 2 4-4" />
            </svg>
            <span>
              <strong>Security posture</strong>
              <span className="posture-detail">
                {guardianComplete
                  ? `${state.rules.length} GUARDIAN protection ${state.rules.length === 1 ? "rule" : "rules"} active`
                  : "No GUARDIAN rules deployed yet"}
              </span>
            </span>
          </div>
        </div>
        {tab === "hunter" && (
          <section className="grid items-stretch gap-4 md:grid-cols-[1.1fr_0.9fr]">
            <div className="hx-panel panel p-6">
              <div className="flex items-start justify-between gap-3">
                <div>
                  <h1 className="text-xl font-semibold tracking-tight">Scan your targets</h1>
                  <p className="mt-1.5 max-w-md text-sm text-[var(--muted)]">
                    HUNTER checks the built-in endpoints for SQL injection, XSS and weak headers, then writes a plain-English fix report.
                  </p>
                </div>
                <Image
                  src="/images/hunter-radar.svg"
                  alt=""
                  aria-hidden="true"
                  width={64}
                  height={48}
                  className="hx-ambient-rings h-12 w-16 shrink-0 rounded-xl object-cover"
                />
              </div>
              <div className="mt-4 rounded-xl border border-[#e6e3dc] bg-[#faf8f4] p-3.5">
                <div className="flex flex-wrap items-center justify-between gap-2.5">
                  <label className="flex cursor-pointer items-start gap-2 text-xs text-[var(--muted)]">
                    <input
                      type="checkbox"
                      className="mt-0.5 h-3.5 w-3.5 accent-[var(--accent)]"
                      checked={authorized}
                      onChange={(e) => setAuthorized(e.target.checked)}
                    />
                    <span>I confirm I am the authorized website owner</span>
                  </label>
                  <span className="inline-flex flex-wrap items-center gap-x-1.5 rounded-full border border-emerald-200 bg-emerald-50 px-2.5 py-1 text-[10px] text-emerald-900">
                    <span className="h-1.5 w-1.5 rounded-full bg-emerald-600" aria-hidden="true" />
                    <span className="font-semibold">Permission Passport</span>
                    <span>localhost:3000 • Live HTTP Probes</span>
                  </span>
                </div>
              </div>
              <div className="mt-3 flex flex-wrap gap-2">
                <button
                  className="btn scan-button"
                  onClick={runScan}
                  disabled={busy === "scan" || !authorized}
                  title={authorized ? undefined : "Confirm you are the authorized website owner first"}
                >
                  {busy === "scan" ? "Scanning…" : "Run scan"}
                </button>
                <button className="btn" onClick={exportReport}>
                  Export Report (.md)
                </button>
              </div>
              <div className="mt-5 grid gap-2 text-xs text-[var(--muted)]">
                <div className="flex min-w-0 items-center gap-2.5 rounded-lg border border-[var(--line)] bg-[var(--panel-2)] px-3 py-2.5">
                  <span className="grid h-8 w-8 shrink-0 place-items-center rounded-full bg-amber-50 text-amber-800">
                    <svg viewBox="0 0 24 24" className="h-4 w-4" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                      <rect x="5" y="10" width="14" height="11" rx="2" />
                      <path d="M8 10V7a4 4 0 0 1 8 0v3m-4 4v3" />
                    </svg>
                  </span>
                  <span className="rounded-md bg-amber-100 px-2 py-1 font-mono text-[10px] font-bold tracking-wide text-amber-900">POST</span>
                  <span className="mono min-w-0 break-all text-[11px] text-[var(--text)]">/api/target/login</span>
                  <span className={`ml-auto shrink-0 rounded-full border px-2 py-1 text-[9px] font-semibold ${state.rules.length > 0 ? "border-emerald-200 bg-emerald-50 text-emerald-800" : "border-amber-200 bg-amber-50 text-amber-900"}`}>
                    {state.rules.length > 0 ? "WAF Active" : "Probe Ready"}
                  </span>
                </div>
                <div className="flex min-w-0 items-center gap-2.5 rounded-lg border border-[var(--line)] bg-[var(--panel-2)] px-3 py-2.5">
                  <span className="grid h-8 w-8 shrink-0 place-items-center rounded-full bg-emerald-50 text-emerald-800">
                    <svg viewBox="0 0 24 24" className="h-4 w-4" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                      <circle cx="10.5" cy="10.5" r="6.5" />
                      <path d="m15.5 15.5 4 4M4 10.5h13M10.5 4c1.7 1.8 2.5 4 2.5 6.5s-.8 4.7-2.5 6.5" />
                    </svg>
                  </span>
                  <span className="rounded-md bg-emerald-100 px-2 py-1 font-mono text-[10px] font-bold tracking-wide text-emerald-900">GET</span>
                  <span className="mono min-w-0 break-all text-[11px] text-[var(--text)]">/api/target/search</span>
                  <span className={`ml-auto shrink-0 rounded-full border px-2 py-1 text-[9px] font-semibold ${state.rules.length > 0 ? "border-emerald-200 bg-emerald-50 text-emerald-800" : "border-amber-200 bg-amber-50 text-amber-900"}`}>
                    {state.rules.length > 0 ? "WAF Active" : "Probe Ready"}
                  </span>
                </div>
              </div>
              <div className="mt-4 rounded-xl border border-[var(--line)] bg-[var(--panel-2)] p-4">
                <div className="flex items-center gap-3">
                  <span className="grid h-10 w-10 shrink-0 place-items-center rounded-2xl bg-gradient-to-br from-amber-100 to-emerald-50 text-amber-800">
                    <svg viewBox="0 0 24 24" className="h-5 w-5" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                      <circle cx="10" cy="10" r="6.5" />
                      <path d="M3.8 10h12.4M10 3.5c1.7 1.8 2.5 4 2.5 6.5s-.8 4.7-2.5 6.5m3.8 2.1 3.2 1.5 3.2-1.5v-4.2L17 13l-3.2 1.4v4.2Z" />
                      <path d="m15.7 16.7.9.9 1.7-1.9" />
                    </svg>
                  </span>
                  <div>
                    <h2 className="text-sm font-semibold">Live External Domain Header Check</h2>
                    <span className="mt-0.5 inline-block text-[10px] font-semibold uppercase tracking-[0.12em] text-[var(--muted)]">Read-only security check</span>
                  </div>
                  <span className="ml-auto shrink-0 rounded-full border border-emerald-200 bg-emerald-50 px-2 py-1 text-[9px] font-semibold tracking-wide text-emerald-800">
                    SSRF-Safe Pinned DNS
                  </span>
                </div>
                <p className="mt-1 text-xs text-[var(--muted)]">
                  Confirm authorization above. Uses a read-only HEAD request with a GET fallback when needed; the destination IP stays pinned.
                </p>
                <form onSubmit={checkHeaders} className="mt-3 flex flex-col gap-2 sm:flex-row" aria-busy={headerBusy}>
                  <label className="sr-only" htmlFor="external-header-url">Public domain URL</label>
                  <input
                    id="external-header-url"
                    type="text"
                    inputMode="url"
                    autoComplete="url"
                    required
                    placeholder="github.com or https://example.com"
                    value={headerUrl}
                    onChange={(event) => setHeaderUrl(event.target.value)}
                    className="min-w-0 flex-1 rounded-full border border-[var(--line)] bg-white px-4 py-2.5 text-sm text-[var(--text)] placeholder:text-[var(--muted)] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--accent)]"
                  />
                  <button
                    className="btn btn-primary shrink-0"
                    type="submit"
                    disabled={headerBusy || !authorized}
                    title={authorized ? undefined : "Confirm website authorization above first"}
                  >
                    {headerBusy ? "Checking…" : "Check Headers"}
                  </button>
                </form>
                <div className="mt-2 flex flex-wrap items-center gap-1.5" role="group" aria-label="Demo domains">
                  <span className="mr-1 text-[10px] text-[var(--muted)]">Try:</span>
                  {["github.com", "example.com", "cloudflare.com"].map((domain) => (
                    <button
                      key={domain}
                      type="button"
                      onClick={() => void checkHeaderUrl(domain)}
                      disabled={headerBusy || !authorized}
                      title={authorized ? `Check ${domain}` : "Confirm website authorization above first"}
                      className="rounded-full border border-[var(--line)] bg-white px-2.5 py-1 text-[10px] font-medium text-[var(--muted)] transition-colors hover:border-[var(--accent)] hover:text-[var(--text)] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--accent)] disabled:cursor-not-allowed disabled:opacity-50"
                    >
                      {domain}
                    </button>
                  ))}
                </div>
                {headerError && (
                  <p className="mt-2 rounded-full border border-rose-200 bg-rose-50 px-3 py-1.5 text-xs text-rose-800" role="alert">{headerError}</p>
                )}
                {headerResult && (
                  <div className="mt-3" aria-live="polite">
                    <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="mono text-[var(--muted)]">{headerResult.url}</span>
                        <span className="mono text-[var(--muted)]">HTTP {headerResult.statusCode}</span>
                        <span className={`rounded-full border px-2 py-0.5 font-semibold ${headerResult.grade === "F" ? "border-rose-200 bg-rose-50 text-rose-800" : "border-emerald-200 bg-emerald-50 text-emerald-800"}`}>
                          Grade {headerResult.grade}
                        </span>
                      </div>
                      <span className="font-medium text-[var(--text)]">
                        {headerResult.score.present}/{headerResult.score.total} present
                      </span>
                    </div>
                    {headerResult.poweredBy && (
                      <p className="mt-2 rounded-lg border border-sky-200 bg-sky-50 px-2.5 py-2 text-[11px] text-sky-900">
                        Informational note: X-Powered-By is exposed ({headerResult.poweredBy}).
                      </p>
                    )}
                    <ul className="mt-2 grid gap-1.5 sm:grid-cols-2">
                      {headerResult.headers.map((header) => (
                        <li
                          key={header.name}
                          className="min-w-0 rounded-lg border border-[var(--line)] bg-[var(--bg)] px-2.5 py-2"
                        >
                          <div className="flex items-center justify-between gap-2 text-xs">
                            <span className="truncate">{header.name}</span>
                            <span className={header.present ? "inline-flex items-center gap-1 rounded-full border border-emerald-200 bg-emerald-50 px-2 py-0.5 text-emerald-800" : "inline-flex items-center gap-1 rounded-full border border-rose-200 bg-rose-50 px-2 py-0.5 text-rose-800"}>
                              <svg viewBox="0 0 16 16" className="h-3.5 w-3.5" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                                {header.present ? (
                                  <>
                                    <path d="M8 1.5 13 3.7v3.7c0 3.1-2 5.5-5 7-3-1.5-5-3.9-5-7V3.7l5-2.2Z" />
                                    <path d="m5.8 7.8 1.5 1.5 3-3.1" />
                                  </>
                                ) : (
                                  <>
                                    <path d="M8 1.5 13 3.7v3.7c0 3.1-2 5.5-5 7-3-1.5-5-3.9-5-7V3.7l5-2.2Z" />
                                    <path d="M8 4.8v3.1m0 2.1h.01" />
                                  </>
                                )}
                              </svg>
                              {header.present ? "Present" : "Missing"}
                            </span>
                          </div>
                          {header.value && (
                            <code className="mono mt-1 block truncate text-[10px] text-[var(--muted)]" title={header.value}>
                              {header.value}
                            </code>
                          )}
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>
              {displayedInsight && (
                <div className="mt-4 rounded-xl border border-[var(--line)] bg-[var(--panel-2)] p-3.5">
                  <div className="flex items-center gap-2">
                    <span className="text-xs font-semibold">
                      {headerResult ? "External domain AI summary" : "AI summary"}
                    </span>
                    <span className="rounded-full border border-amber-200 bg-amber-50 px-2 py-0.5 text-[10px] font-medium text-amber-800">
                      {displayedInsight.source === "gemini" ? "Gemini live" : "offline fallback"}
                    </span>
                  </div>
                  <p className="mt-1.5 text-xs leading-relaxed text-[var(--muted)]">
                    {displayedInsight.summary}
                  </p>
                </div>
              )}
            </div>

            <div className="hx-panel panel p-6">
              <h2 className="text-sm font-semibold">Findings</h2>
              {headerResult && headerRemediation && (
                <div className="mt-3 rounded-xl border border-amber-200 bg-amber-50/70 p-3.5">
                  <div className="text-sm font-semibold text-amber-950">
                    External header findings · {headerResult.url}
                  </div>
                  <p className="mt-1 text-xs leading-relaxed text-amber-950/80">
                    Missing: {headerResult.missingHeaders.join(", ")}. Add these response headers in your application or web server configuration.
                  </p>
                  <div className="mt-3 grid gap-3">
                    <div>
                      <div className="mb-1 text-[11px] font-semibold text-amber-950">next.config.ts</div>
                      <pre className="overflow-x-auto rounded-lg border border-amber-200 bg-white p-3 text-[10px] leading-relaxed text-[var(--text)]"><code>{headerRemediation.nextConfig}</code></pre>
                    </div>
                    <div>
                      <div className="mb-1 text-[11px] font-semibold text-amber-950">Nginx</div>
                      <pre className="overflow-x-auto rounded-lg border border-amber-200 bg-white p-3 text-[10px] leading-relaxed text-[var(--text)]"><code>{headerRemediation.nginx}</code></pre>
                    </div>
                  </div>
                  {headerResult.missingHeaders.includes("Content-Security-Policy") && (
                    <p className="mt-2 text-[10px] leading-relaxed text-amber-950/75">
                      Review the Content-Security-Policy against your site’s scripts and assets before deploying.
                    </p>
                  )}
                </div>
              )}
              {findings.length === 0 ? (
                <div className="mt-4 overflow-hidden rounded-2xl border border-[var(--line)] bg-gradient-to-br from-[#fffdf8] via-white to-[#f4faf6] p-5">
                  <div className="flex flex-col items-center text-center">
                    <Image
                      src="/images/hunter-radar.svg"
                      alt=""
                      aria-hidden="true"
                      width={240}
                      height={180}
                      className="hx-ambient-rings h-auto w-52 max-w-full rounded-2xl"
                    />
                    <h3 className="mt-2 text-base font-semibold tracking-tight">Your first scan starts here</h3>
                    <p className="mt-1 max-w-xs text-xs leading-relaxed text-[var(--muted)]">
                      No scan yet. Run HUNTER to discover risks and get clear next steps.
                    </p>
                  </div>
                  <div className="mt-5 grid gap-2 sm:grid-cols-3">
                    {[
                      { number: "01", title: "Confirm access", detail: "Verify you own the target" },
                      { number: "02", title: "Run HUNTER", detail: "Check endpoints and headers" },
                      { number: "03", title: "Deploy a rule", detail: "Push a fix to GUARDIAN" },
                    ].map((step) => (
                      <div key={step.number} className="rounded-xl border border-[var(--line)] bg-white/80 p-3">
                        <span className="grid h-6 w-6 place-items-center rounded-full bg-amber-50 text-[10px] font-bold text-amber-800">{step.number}</span>
                        <div className="mt-2 text-xs font-semibold">{step.title}</div>
                        <p className="mt-0.5 text-[10px] leading-relaxed text-[var(--muted)]">{step.detail}</p>
                      </div>
                    ))}
                  </div>
                </div>
              ) : (
                <ul className="hx-findings-list mt-3 space-y-3">
                  {findings.map((f) => (
                    <li key={f.id} data-entry-id={f.id} className="hx-finding-item rounded-xl border border-[var(--line)] bg-[var(--panel-2)] p-3.5">
                      <div className="flex items-start justify-between gap-3">
                        <div className="flex min-w-0 items-start gap-2.5">
                          <span className={`mt-0.5 grid h-8 w-8 shrink-0 place-items-center rounded-full ${f.severity === "critical" ? "bg-rose-50 text-rose-800" : "bg-amber-50 text-amber-800"}`}>
                            <svg viewBox="0 0 20 20" className="h-4 w-4" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                              <path d="m10 2 7 3v5.2c0 4.2-2.8 6.8-7 8.8-4.2-2-7-4.6-7-8.8V5l7-3Z" />
                              <path d="M10 6.2v4.1m0 2.5h.01" />
                            </svg>
                          </span>
                          <div className="min-w-0">
                            <div className="text-sm font-medium">{f.title}</div>
                            <div className="mono mt-0.5 text-[11px] text-[var(--muted)]">{f.endpoint}</div>
                          </div>
                        </div>
                        <span
                          className={
                            f.severity === "critical"
                              ? "rounded-full border border-rose-200 bg-rose-50 px-2.5 py-1 text-[11px] font-medium text-rose-800"
                              : f.severity === "high"
                                ? "rounded-full border border-amber-200 bg-amber-50 px-2.5 py-1 text-[11px] font-medium text-amber-800"
                                : f.severity === "medium"
                                  ? "rounded-full border border-amber-200 bg-amber-50 px-2.5 py-1 text-[11px] font-medium text-amber-800"
                                  : "rounded-full border border-emerald-200 bg-emerald-50 px-2.5 py-1 text-[11px] font-medium text-emerald-800"
                          }
                        >
                          {f.severity}
                        </span>
                      </div>
                      <p className="mt-2 text-xs leading-relaxed text-[var(--muted)]">{f.plain}</p>
                      <p className="mt-2 text-xs leading-relaxed">
                        <span className="text-[var(--muted)]">
                          {f.id.startsWith("external-header:") && f.severity === "low" ? "Status: " : "Fix: "}
                        </span>
                        {f.id.startsWith("external-header:")
                          ? f.fix
                          : state.insight?.fixes[f.title] ?? f.fix}
                      </p>
                      {f.id.startsWith("external-header:") ? (
                        <span className="mt-3 inline-flex cursor-not-allowed rounded-full border border-sky-200 bg-sky-50 px-3 py-1.5 text-[11px] font-medium text-sky-800">
                          External target (advisory only)
                        </span>
                      ) : (
                        <button
                          className="btn mt-3"
                          onClick={() => post({ action: "push-rule", findingId: f.id })}
                          disabled={isRuleActive(f)}
                        >
                          {isRuleActive(f) ? "Rule active in GUARDIAN" : "Push rule to GUARDIAN"}
                        </button>
                      )}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </section>
        )}

        {tab === "guardian" && (
          <section className="grid gap-4 md:grid-cols-[0.9fr_1.1fr]">
            <div className="hx-panel panel p-6">
              <h1 className="text-xl font-semibold tracking-tight">GUARDIAN Live WAF</h1>
              <p className="mt-1.5 text-sm text-[var(--muted)]">
                Watch requests as they arrive and decide how attacks are handled.
              </p>
              <div className="mt-4 flex gap-2">
                <button
                  className={`btn ${state.mode === "auto" ? "btn-primary" : ""}`}
                  onClick={() => post({ action: "mode", mode: "auto" })}
                >
                  Auto-Block
                </button>
                <button
                  className={`btn ${state.mode === "approval" ? "btn-primary" : ""}`}
                  onClick={() => post({ action: "mode", mode: "approval" })}
                >
                  Admin Approval
                </button>
                <button
                  className={`btn ${state.mode === "monitoring" ? "btn-primary" : ""}`}
                  onClick={() => post({ action: "mode", mode: "monitoring" })}
                >
                  Monitoring
                </button>
              </div>
              <div className="mt-4 text-xs text-[var(--muted)]">
                Active rules: <span className="mono text-[var(--text)]">{state.rules.length}</span>
              </div>
              {state.rules.length === 0 ? (
                <p className="mt-2 text-xs text-[var(--muted)]">
                  Push a HUNTER finding to activate your first rule.
                </p>
              ) : (
                <ul className="mt-3 space-y-2">
                  {state.rules.map((rule, index) => {
                    const finding = state.findings.find((item) => item.rule === rule);
                    return (
                      <li
                        key={`${rule}-${index}`}
                        className="rounded-lg border border-[var(--line)] bg-[var(--panel-2)] p-3"
                      >
                        <div className="flex items-start justify-between gap-3 text-xs">
                          <span className="text-[var(--muted)]">Target endpoint</span>
                          <span className="mono break-all text-right">
                            {finding?.endpoint ?? "Unknown target"}
                          </span>
                        </div>
                        <div className="mt-2">
                          <div className="text-xs text-[var(--muted)]">Blocked pattern</div>
                          <code className="mono mt-1 block break-all text-xs">{rule}</code>
                        </div>
                        <div className="mt-2 flex items-center justify-between text-xs">
                          <span className="text-[var(--muted)]">Source</span>
                          <span className="rounded-full border border-amber-200 bg-amber-50 px-2 py-1 text-[10px] font-medium text-amber-800">
                            HUNTER AI
                          </span>
                        </div>
                      </li>
                    );
                  })}
                </ul>
              )}
              {state.pendingApprovals.length > 0 && (
                <div className="mt-4 space-y-2">
                  <div className="text-xs font-medium">Held for approval</div>
                  {state.pendingApprovals.map((approval) => {
                    const event = state.events.find((item) => item.id === approval.eventId);
                    if (!event) return null;
                    return (
                      <div
                        key={approval.eventId}
                        className="rounded-lg border border-[var(--line)] bg-[var(--panel-2)] p-2.5"
                      >
                        <div className="mono truncate text-[11px]">{event.endpoint}</div>
                        <div className="mono mt-1 truncate text-[11px] text-[var(--muted)]">
                          {event.payload}
                        </div>
                        <div className="mt-2 flex flex-wrap gap-2">
                          <button
                            className="btn btn-danger"
                            onClick={() => post({ action: "approve-block", eventId: event.id })}
                          >
                            Approve Block
                          </button>
                          <button
                            className="btn"
                            onClick={() => post({ action: "allow-once", eventId: event.id })}
                          >
                            Allow Once
                          </button>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
              {state.pending.length > 0 && (
                <div className="mt-4 space-y-2">
                  <div className="text-xs font-medium">Waiting for approval</div>
                  {state.pending.map((p) => (
                    <div key={p.id} className="flex items-center gap-2 rounded-lg border border-[var(--line)] bg-[var(--panel-2)] p-2.5">
                      <span className="mono flex-1 truncate text-[11px]">{p.rule}</span>
                      <button className="btn" onClick={() => post({ action: "approve", pendingId: p.id })}>
                        Approve
                      </button>
                      <button className="btn btn-danger" onClick={() => post({ action: "reject", pendingId: p.id })}>
                        Reject
                      </button>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="hx-panel panel p-6">
              <h2 className="text-sm font-semibold">Live request log</h2>
              {state.events.length === 0 ? (
                <div className="mt-3 rounded-2xl border border-[var(--line)] bg-gradient-to-br from-white to-[#f2faf5] p-4">
                  <div className="flex items-center justify-between gap-3">
                    <span className="inline-flex items-center gap-2 rounded-full border border-emerald-200 bg-emerald-50 px-3 py-1.5 text-xs font-semibold text-emerald-800">
                      <span className="hx-active-status-dot" aria-hidden="true" />
                      Armed &amp; Monitoring
                    </span>
                    <span className="text-[10px] font-medium uppercase tracking-[0.12em] text-[var(--muted)]">GUARDIAN WAF</span>
                  </div>
                  <Image
                    src="/images/guardian-shield.svg"
                    alt=""
                    aria-hidden="true"
                    width={240}
                    height={180}
                    className="hx-ambient-rings mx-auto mt-4 h-auto w-56 max-w-full rounded-2xl"
                  />
                  <p className="mx-auto mt-3 max-w-sm text-center text-sm leading-relaxed text-[var(--muted)]">
                    Nothing yet. Use the Attack Simulator below to send a test attack.
                  </p>
                </div>
              ) : (
                <ul className="hx-event-list mt-3 space-y-2">
                  {state.events.map((e) => (
                    <li key={e.id} data-entry-id={e.id} className="hx-event-item rounded-lg border border-[var(--line)] bg-[var(--panel-2)] p-3">
                      <div className="flex items-center justify-between gap-2">
                        <span className="mono text-[11px] text-[var(--muted)]">{e.endpoint}</span>
                        <span
                          className={
                            e.status === "pending"
                              ? "rounded-full border border-amber-200 bg-amber-50 px-2.5 py-1 text-[11px] font-medium text-amber-800"
                              : e.status === "blocked"
                                ? "rounded-full border border-emerald-200 bg-emerald-50 px-2.5 py-1 text-[11px] font-medium text-emerald-800"
                                : "rounded-full border border-rose-200 bg-rose-50 px-2.5 py-1 text-[11px] font-medium text-rose-800"
                          }
                        >
                          {e.status}
                        </span>
                      </div>
                      <div className="mono mt-1.5 truncate text-xs">{e.payload}</div>
                      <p className="mt-1.5 text-[11px] leading-relaxed text-[var(--muted)]">{e.note}</p>
                      {e.ai && (
                        <p className="mt-1.5 border-l-2 border-[var(--accent)] pl-2 text-[11px] leading-relaxed">
                          {e.ai}
                        </p>
                      )}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </section>
        )}

        {tab === "intel" && (
          <section className="grid gap-4 md:grid-cols-3">
            <div className="hx-panel panel p-6 md:col-span-2">
              <div className="flex items-start justify-between gap-4">
                <div>
                  <h1 className="text-xl font-semibold tracking-tight">AI Intelligence</h1>
                  <p className="mt-1.5 max-w-md text-sm text-[var(--muted)]">
                    Plain-English explanations of what each attack does and why it matters.
                  </p>
                </div>
                <Image
                  src="/images/ai-intelligence.svg"
                  alt=""
                  aria-hidden="true"
                  width={144}
                  height={108}
                  className="hx-ambient-rings h-auto w-36 shrink-0 rounded-2xl max-sm:w-24"
                />
              </div>
              {displayedInsight && (
                <div className="mt-4 rounded-xl border border-[var(--line)] bg-[var(--panel-2)] p-3.5">
                  <div className="flex items-center gap-2">
                    <span className="text-xs font-semibold">
                      {headerResult ? "External domain AI summary" : "Latest AI insight"}
                    </span>
                    <span className="rounded-full border border-amber-200 bg-amber-50 px-2 py-0.5 text-[10px] font-medium text-amber-800">
                      {displayedInsight.source === "gemini" ? "Gemini live" : "offline fallback"}
                    </span>
                  </div>
                  <p className="mt-1.5 text-xs leading-relaxed text-[var(--muted)]">
                    {displayedInsight.summary}
                  </p>
                </div>
              )}
              <div className="mt-4 grid gap-3 sm:grid-cols-3">
                {[
                  {
                    t: "SQL Injection",
                    d: "Tricks a database into running attacker-written commands, often bypassing login.",
                  },
                  {
                    t: "Cross-Site Scripting",
                    d: "Injects script into a page so it runs in another visitor's browser.",
                  },
                  {
                    t: "Brute-Force",
                    d: "Tries many passwords quickly until one works. Rate limits stop it.",
                  },
                ].map((c) => (
                  <div key={c.t} className="rounded-xl border border-[var(--line)] bg-[var(--panel-2)] p-3.5">
                    <div className="text-sm font-medium">{c.t}</div>
                    <p className="mt-1.5 text-xs leading-relaxed text-[var(--muted)]">{c.d}</p>
                  </div>
                ))}
              </div>
            </div>

            <div className="hx-panel panel p-6">
              <h2 className="text-sm font-semibold">Scan history</h2>
              {state.scans.length === 0 ? (
                <p className="mt-2 text-sm text-[var(--muted)]">No scans recorded yet.</p>
              ) : (
                <ul className="mt-3 space-y-2">
                  {state.scans.map((s) => (
                    <li key={s.id} className="flex items-center justify-between rounded-lg border border-[var(--line)] bg-[var(--panel-2)] px-3 py-2 text-xs">
                      <span className="text-[var(--muted)]">
                        {new Date(s.at).toLocaleTimeString()}
                      </span>
                      <span>{s.findings} findings</span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </section>
        )}
      </main>

      <div className="pointer-events-none fixed inset-x-0 bottom-0 z-30">
        <div className="mx-auto max-w-6xl px-5">
          <div className="hx-sim pointer-events-auto mb-6 flex w-full flex-wrap items-center gap-3 rounded-2xl border border-[#e6e3dc] bg-[#fffdf9] px-6 py-4 shadow-[0_1px_2px_rgba(24,24,27,0.04),0_10px_28px_-14px_rgba(24,24,27,0.09)]">
            <div className="mr-1">
              <div className="text-xs font-semibold">Attack Simulator</div>
              <div className="text-[11px] text-[var(--muted)]">Send a test attack to the built-in targets</div>
            </div>
            {ATTACKS.map((a) => (
              <button
                key={a.kind}
                className="btn btn-danger"
                title={a.hint}
                onClick={() => launch(a.kind)}
                disabled={busy === a.kind}
              >
                {busy === a.kind ? "Sending…" : a.label}
              </button>
            ))}
            <button className="btn ml-auto" onClick={() => post({ action: "reset" })}>
              Reset
            </button>
          </div>
        </div>
      </div>

      {toast && (
        <div
          ref={toastRef}
          role="status"
          className="fixed bottom-24 left-1/2 z-40 -translate-x-1/2 rounded-full border border-[var(--line)] bg-white px-5 py-3 text-sm text-[var(--text)] shadow-[0_16px_40px_-20px_rgba(63,48,20,0.45)]"
        >
          {toast}
        </div>
      )}
    </div>
  );
}
