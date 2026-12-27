"use client";

import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import Image from "next/image";
import { useRouter } from "next/navigation";
import { gsap } from "gsap";
import { useGSAP } from "@gsap/react";
import EarthBackdrop from "@/components/EarthBackdrop";
import ExperienceView from "@/components/ExperienceView";
import type { AttackKind, State } from "@/lib/store";

gsap.registerPlugin(useGSAP);

type Tab = "world" | "hunter" | "guardian" | "intel" | "paths";

type HeaderCheckResult = {
  url: string;
  statusCode: number;
  score: { present: number; total: number };
  headers: { name: string; value: string | null; present: boolean }[];
};

const TABS: { id: Tab; label: string }[] = [
  { id: "world", label: "Explore" },
  { id: "hunter", label: "HUNTER" },
  { id: "guardian", label: "GUARDIAN" },
  { id: "intel", label: "AI intelligence" },
  { id: "paths", label: "Path review" },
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

async function readBody<T>(response: Response): Promise<T> {
  const data: unknown = await response.json().catch(() => null);
  if (data === null) throw new Error("The server returned an empty response.");
  return data as T;
}

async function readJson<T>(response: Response): Promise<T> {
  const data = await readBody<unknown>(response);
  if (!response.ok) {
    const message =
      data && typeof data === "object" && "error" in data && typeof data.error === "string"
        ? data.error
        : `Request failed (${response.status}). Please try again.`;
    throw new Error(message);
  }
  return data as T;
}

export default function CommandCenter({ accountName }: { accountName: string }) {
  const router = useRouter();
  const [state, setState] = useState<State>(EMPTY);
  const [tab, setTab] = useState<Tab>("world");
  const [busy, setBusy] = useState<string | null>(null);
  const [toast, setToast] = useState<string | null>(null);
  const [authorized, setAuthorized] = useState(false);
  const [authStatus, setAuthStatus] = useState<"loading" | "signed-out" | "signed-in" | "unconfigured">("loading");
  const [authUsername, setAuthUsername] = useState("");
  const [authPassword, setAuthPassword] = useState("");
  const [authBusy, setAuthBusy] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);
  const [headerUrl, setHeaderUrl] = useState("");
  const [headerResult, setHeaderResult] = useState<HeaderCheckResult | null>(null);
  const [headerError, setHeaderError] = useState<string | null>(null);
  const [headerBusy, setHeaderBusy] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const root = useRef<HTMLDivElement>(null);
  const toastRef = useRef<HTMLDivElement>(null);
  const hasAnimatedTabRef = useRef(false);
  const animatedFindingIds = useRef(new Set<string>());
  const animatedEventIds = useRef(new Set<string>());

  const refresh = useCallback(async () => {
    const res = await fetch("/api/state", { cache: "no-store" });
    const next = await readJson<State>(res);
    setState(next);
    return next;
  }, []);

  useEffect(() => {
    let active = true;
    fetch("/api/auth/session", { cache: "no-store" })
      .then(readJson<{ authenticated: boolean; configured: boolean }>)
      .then(async (session) => {
        if (!active) return;
        setAuthStatus(!session.configured ? "unconfigured" : session.authenticated ? "signed-in" : "signed-out");
        if (session.authenticated) await refresh();
      })
      .catch((error: unknown) => {
        if (active) setActionError(error instanceof Error ? error.message : "Could not load HUNTERX session.");
      });
    return () => {
      active = false;
    };
  }, [refresh]);

  const signIn = useCallback(async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setAuthBusy(true);
    setAuthError(null);
    try {
      const response = await fetch("/api/auth/login", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ username: authUsername, password: authPassword }),
      });
      await readJson<{ authenticated: boolean }>(response);
      setAuthStatus("signed-in");
      setAuthPassword("");
      await refresh();
    } catch (error) {
      setAuthError(error instanceof Error ? error.message : "Sign-in failed.");
    } finally {
      setAuthBusy(false);
    }
  }, [authPassword, authUsername, refresh]);

  const signOut = useCallback(async () => {
    setAuthBusy(true);
    setAuthError(null);
    try {
      const response = await fetch("/api/auth/logout", { method: "POST" });
      if (!response.ok) throw new Error(`Sign-out failed (${response.status}).`);
      setAuthStatus("signed-out");
      setState(EMPTY);
      router.replace("/");
    } catch (error) {
      setAuthError(error instanceof Error ? error.message : "Sign-out failed.");
    } finally {
      setAuthBusy(false);
    }
  }, [router]);

  const post = useCallback(
    async (body: Record<string, unknown>) => {
      setActionError(null);
      const res = await fetch("/api/state", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
      });
      const next = await readJson<State>(res);
      setState(next);
      return next;
    },
    [],
  );

  const runAction = useCallback(
    async (action: () => Promise<unknown>, successMessage?: string) => {
      setActionError(null);
      try {
        await action();
        if (successMessage) setToast(successMessage);
      } catch (error) {
        setActionError(error instanceof Error ? error.message : "The action failed. Please try again.");
      }
    },
    [],
  );

  useGSAP(
    () => {
      const isTabChange = hasAnimatedTabRef.current;
      hasAnimatedTabRef.current = true;
      const tl = gsap.timeline({ defaults: { ease: "power3.out" } });
      const header = root.current?.querySelector(".hx-header");
      const panels = root.current?.querySelectorAll(".hx-panel");
      const simulator = root.current?.querySelector(".hx-sim");
      if (!isTabChange && header) {
        tl.from(header, { y: -18, autoAlpha: 0, duration: 0.5 });
      }
      if (panels?.length) {
        tl.from(panels, { y: 14, autoAlpha: 0, duration: 0.4, stagger: 0.06 }, isTabChange ? 0 : "-=0.25");
      }
      if (!isTabChange && simulator) {
        tl.from(simulator, { y: 40, autoAlpha: 0, duration: 0.5 }, "-=0.3");
      }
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
      dependencies: [tab, state.rules.length, state.scans.length, state.findings.length, state.insight, busy],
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
    { scope: root, dependencies: [tab, state.findings, state.events] },
  );

  useEffect(() => {
    if (!toast || !toastRef.current) return;
    gsap.fromTo(
      toastRef.current,
      { y: 14, autoAlpha: 0 },
      { y: 0, autoAlpha: 1, duration: 0.3, ease: "power2.out" },
    );
    const timeout = window.setTimeout(() => setToast(null), 4500);
    return () => window.clearTimeout(timeout);
  }, [toast]);

  const launch = useCallback(
    async (kind: AttackKind) => {
      setBusy(kind);
      setActionError(null);
      try {
        if (kind === "sqli") {
          const res = await fetch("/api/target/login", {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ username: "admin' OR '1'='1", password: "x" }),
          });
          const data = await readBody<{ pending?: boolean; blocked?: boolean; warning?: string }>(res);
          if (!res.ok && res.status !== 401 && !data.pending && !data.blocked) {
            throw new Error(`SQL injection simulation failed (${res.status}).`);
          }
          setToast(
            data.pending
              ? "GUARDIAN held the SQL injection for admin approval."
              : data.blocked
                ? "GUARDIAN blocked the SQL injection."
                : "Injection-like credentials were rejected; no access was granted.",
          );
        } else if (kind === "xss") {
          const res = await fetch(
            "/api/target/search?q=" + encodeURIComponent("<script>alert('xss')</script>"),
          );
          const contentType = res.headers.get("content-type") ?? "";
          const data = contentType.includes("application/json")
            ? await readBody<{ pending?: boolean; blocked?: boolean }>(res)
            : { pending: false, blocked: false };
          if (!res.ok && !contentType.includes("application/json")) {
            throw new Error(`XSS simulation failed (${res.status}).`);
          }
          setToast(
            data.pending
              ? "GUARDIAN held the XSS payload for admin approval."
              : data.blocked
                ? "GUARDIAN blocked the XSS payload."
                : "Markup-like search input was handled as text; no HTML was reflected.",
          );
        } else {
          let held = 0;
          let blocked = 0;
          for (let i = 0; i < 4; i++) {
            const res = await fetch("/api/target/login", {
              method: "POST",
              headers: { "content-type": "application/json" },
              body: JSON.stringify({ username: "admin", password: `guess${i}` }),
            });
            const data = await readBody<{ pending?: boolean; blocked?: boolean }>(res);
            if (!res.ok && !data.pending && !data.blocked && res.status !== 401) {
              throw new Error(`Brute-force simulation failed (${res.status}).`);
            }
            if (data.pending) held += 1;
            else if (data.blocked) blocked += 1;
          }
          setToast(
            held > 0
              ? `GUARDIAN held ${held} brute-force request${held === 1 ? "" : "s"} for admin approval.`
              : blocked > 0
                ? `GUARDIAN blocked ${blocked} brute-force request${blocked === 1 ? "" : "s"}.`
                : "Four invalid password guesses were rejected by the built-in target.",
          );
        }
        const next = await refresh();
        const latest = next.events[0];
        setBusy(null);
        if (latest && !latest.ai) void post({ action: "explain-event", eventId: latest.id }).catch((error: unknown) => {
          setActionError(error instanceof Error ? error.message : "Could not load the AI event explanation.");
        });
      } catch (error) {
        setActionError(error instanceof Error ? error.message : "The simulation request failed.");
      } finally {
        setBusy(null);
      }
    },
    [post, refresh],
  );

  const runScan = useCallback(async () => {
    setBusy("scan");
    setActionError(null);
    try {
      await post({ action: "scan" });
      setToast("Local HUNTER control checks are up to date.");
    } catch (error) {
      setActionError(error instanceof Error ? error.message : "The HUNTER scan failed.");
    } finally {
      setBusy(null);
    }
  }, [post]);

  const checkHeaders = useCallback(async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!authorized) {
      setHeaderError("Confirm you are authorized to assess this website first.");
      return;
    }
    setHeaderBusy(true);
    setHeaderError(null);
    setHeaderResult(null);
    try {
      const response = await fetch("/api/hunter/headers", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ url: headerUrl, authorized: true }),
      });
      const data = await readJson<HeaderCheckResult>(response);
      setHeaderResult(data);
    } catch (error) {
      setHeaderError(error instanceof Error ? error.message : "Could not read the header-check response. Please try again.");
    } finally {
      setHeaderBusy(false);
    }
  }, [authorized, headerUrl]);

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
      "## Recorded Checks",
      "",
      ...(state.findings.length === 0
        ? ["No findings recorded yet."]
        : state.findings.flatMap((f) => [
            `### ${f.title} (${f.severity})`,
            "",
            `- Endpoint: \`${f.endpoint}\``,
            `- What it means: ${f.plain}`,
            `- Fix: ${f.fix}`,
            `- WAF rule: \`${f.rule}\``,
            `- Pushed to GUARDIAN: ${f.pushed ? "yes" : "no"}`,
            "",
          ])),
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
  }, [state]);

  const scoreTone =
    state.score >= 70 ? "var(--ok)" : state.score >= 45 ? "var(--accent)" : "var(--danger)";
  const scanComplete = state.scans.length > 0 || state.findings.length > 0;
  const aiComplete = Boolean(state.insight);
  const guardianComplete = state.rules.length > 0 || state.findings.some((finding) => finding.pushed);
  const activeWorkflowStep = busy === "scan" ? 0 : !scanComplete ? 0 : !aiComplete ? 1 : !guardianComplete ? 2 : -1;

  return (
    <div id="command-center" ref={root} className="hx-command min-h-screen pb-32">
      <EarthBackdrop />
      <header className="hx-header sticky top-0 z-20 border-b border-[var(--line)] bg-[var(--bg)]/90 backdrop-blur">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center gap-4 px-5 py-3">
          <div className="flex items-center gap-2.5">
            <span className="hx-brand-mark" aria-hidden="true">
              HX
            </span>
            <div className="leading-tight">
              <div className="text-sm font-semibold tracking-tight">HUNTERX</div>
              <div className="text-[11px] text-[var(--muted)]">Security operations</div>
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

          <div className="ml-auto flex items-center gap-3">
            <div className="score-readout" aria-label={`Security score ${state.score} out of 100`}>
              <span>Posture</span>
              <strong style={{ color: scoreTone }}>{state.score}<small>/100</small></strong>
            </div>
            {authStatus === "signed-in" ? (
              <div className="flex items-center gap-2">
                <span className="max-w-32 truncate text-[11px] text-[var(--muted)]" title={accountName}>{accountName}</span>
                <button className="btn" type="button" onClick={signOut} disabled={authBusy}>
                  {authBusy ? "Signing out…" : "Sign out"}
                </button>
              </div>
            ) : authStatus === "signed-out" ? (
              <form onSubmit={signIn} className="flex flex-wrap items-center gap-2">
                <label className="sr-only" htmlFor="admin-username">Admin username</label>
                <input
                  id="admin-username"
                  type="text"
                  autoComplete="username"
                  maxLength={128}
                  required
                  value={authUsername}
                  onChange={(event) => setAuthUsername(event.target.value)}
                  placeholder="Admin username"
                  className="w-36 rounded-full border border-[var(--line)] bg-white px-3 py-2 text-xs"
                />
                <label className="sr-only" htmlFor="admin-password">Admin password</label>
                <input
                  id="admin-password"
                  type="password"
                  autoComplete="current-password"
                  maxLength={1024}
                  required
                  value={authPassword}
                  onChange={(event) => setAuthPassword(event.target.value)}
                  placeholder="Admin password"
                  className="w-36 rounded-full border border-[var(--line)] bg-white px-3 py-2 text-xs"
                />
                <button className="btn btn-primary" type="submit" disabled={authBusy}>
                  {authBusy ? "Signing in…" : "Sign in"}
                </button>
              </form>
            ) : authStatus === "unconfigured" ? (
              <span className="max-w-48 text-right text-[11px] text-[var(--danger)]" role="status">
                Admin authentication is not configured
              </span>
            ) : null}
          </div>
        </div>
      </header>
      {authError && (
        <div className="hx-action-error" role="alert">
          <span>{authError}</span>
          <button type="button" onClick={() => setAuthError(null)} aria-label="Dismiss sign-in error">×</button>
        </div>
      )}
      {actionError && (
        <div className="hx-action-error" role="alert">
          <span>{actionError}</span>
          <button type="button" onClick={() => setActionError(null)} aria-label="Dismiss error">×</button>
        </div>
      )}

      <main className={tab === "world" || tab === "paths" ? "experience-main" : "mx-auto max-w-6xl px-5 py-6"}>
        {(tab !== "world" && tab !== "paths") && (
        <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
          <div className="workflow-pill" aria-label="Workflow: HUNTER scan, AI explanation, GUARDIAN virtual protection">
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
                  ? `${state.rules.length} GUARDIAN virtual ${state.rules.length === 1 ? "rule" : "rules"} active on demo routes`
                  : "No GUARDIAN virtual rules active on demo routes"}
              </span>
            </span>
          </div>
        </div>
        )}
        {tab === "world" && (
          <ExperienceView
            state={state}
            view="world"
            onOpenHunter={() => setTab("hunter")}
            onOpenPaths={() => setTab("paths")}
            onOpenGuardian={() => setTab("guardian")}
          />
        )}
        {tab === "paths" && (
          <ExperienceView
            state={state}
            view="paths"
            onOpenHunter={() => setTab("hunter")}
            onOpenPaths={() => setTab("paths")}
            onOpenGuardian={() => setTab("guardian")}
          />
        )}
        {tab === "hunter" && (
          <section className="grid gap-4 md:grid-cols-[1.1fr_0.9fr]">
            <div className="hx-panel panel p-6">
              <div className="flex items-start justify-between gap-3">
                <div>
                  <h1 className="text-xl font-semibold tracking-tight">Review local security checks</h1>
                  <p className="mt-1.5 max-w-md text-sm text-[var(--muted)]">
                    HUNTER records seeded control-test scenarios for the built-in demo endpoints. It does not probe external applications.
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
              <label className="mt-4 flex cursor-pointer items-start gap-2 text-xs text-[var(--muted)]">
                <input
                  type="checkbox"
                  className="mt-0.5 h-3.5 w-3.5 accent-[var(--accent)]"
                  checked={authorized}
                  onChange={(e) => setAuthorized(e.target.checked)}
                />
                <span>I confirm I am the authorized website owner</span>
              </label>
              <div className="mt-3 flex flex-wrap gap-2">
                <button
                  className="btn btn-primary"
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
                <div className="mono flex items-center gap-2.5 rounded-lg border border-[var(--line)] bg-[var(--panel-2)] px-3 py-2.5">
                  <span className="grid h-8 w-8 shrink-0 place-items-center rounded-full bg-amber-50 text-amber-800">
                    <svg viewBox="0 0 24 24" className="h-4 w-4" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                      <rect x="5" y="10" width="14" height="11" rx="2" />
                      <path d="M8 10V7a4 4 0 0 1 8 0v3m-4 4v3" />
                    </svg>
                  </span>
                  <span>POST /api/target/login</span>
                </div>
                <div className="mono flex items-center gap-2.5 rounded-lg border border-[var(--line)] bg-[var(--panel-2)] px-3 py-2.5">
                  <span className="grid h-8 w-8 shrink-0 place-items-center rounded-full bg-emerald-50 text-emerald-800">
                    <svg viewBox="0 0 24 24" className="h-4 w-4" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                      <circle cx="10.5" cy="10.5" r="6.5" />
                      <path d="m15.5 15.5 4 4M4 10.5h13M10.5 4c1.7 1.8 2.5 4 2.5 6.5s-.8 4.7-2.5 6.5" />
                    </svg>
                  </span>
                  <span>GET /api/target/search</span>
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
                </div>
                <p className="mt-1 text-xs text-[var(--muted)]">
                  Confirm authorization above. Sends a read-only HEAD request to a public domain.
                </p>
                <form onSubmit={checkHeaders} className="mt-3 flex flex-col gap-2 sm:flex-row" aria-busy={headerBusy}>
                  <label className="sr-only" htmlFor="external-header-url">Public domain URL</label>
                  <input
                    id="external-header-url"
                    type="url"
                    autoComplete="url"
                    required
                    placeholder="https://example.com"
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
                {headerError && (
                  <p className="mt-2 rounded-full border border-rose-200 bg-rose-50 px-3 py-1.5 text-xs text-rose-800" role="alert">{headerError}</p>
                )}
                {headerResult && (
                  <div className="mt-3" aria-live="polite">
                    <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                      <span className="mono text-[var(--muted)]">
                        {headerResult.url} · HTTP {headerResult.statusCode}
                      </span>
                      <span className="font-medium text-[var(--text)]">
                        {headerResult.score.present}/{headerResult.score.total} present
                      </span>
                    </div>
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
              {state.insight && (
                <div className="mt-4 rounded-xl border border-[var(--line)] bg-[var(--panel-2)] p-3.5">
                  <div className="flex items-center gap-2">
                    <span className="text-xs font-semibold">AI summary</span>
                    <span className="rounded-full border border-amber-200 bg-amber-50 px-2 py-0.5 text-[10px] font-medium text-amber-800">
                      {state.insight.source === "gemini" ? "Gemini live" : "offline fallback"}
                    </span>
                  </div>
                  <p className="mt-1.5 text-xs leading-relaxed text-[var(--muted)]">
                    {state.insight.summary}
                  </p>
                </div>
              )}
            </div>

            <div className="hx-panel panel p-6">
              <h2 className="text-sm font-semibold">Findings</h2>
              {state.findings.length === 0 ? (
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
                    <h3 className="mt-2 text-base font-semibold tracking-tight">Your local checks start here</h3>
                    <p className="mt-1 max-w-xs text-xs leading-relaxed text-[var(--muted)]">
                      No checks recorded yet. Run HUNTER to review the built-in control scenarios.
                    </p>
                  </div>
                  <div className="mt-5 grid gap-2 sm:grid-cols-3">
                    {[
                      { number: "01", title: "Confirm access", detail: "Verify you own the target" },
                      { number: "02", title: "Run HUNTER", detail: "Review local control scenarios" },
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
                  {state.findings.map((f) => (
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
                                : "rounded-full border border-emerald-200 bg-emerald-50 px-2.5 py-1 text-[11px] font-medium text-emerald-800"
                          }
                        >
                          {f.severity}
                        </span>
                      </div>
                      <p className="mt-2 text-xs leading-relaxed text-[var(--muted)]">{f.plain}</p>
                      <p className="mt-2 text-xs leading-relaxed">
                        <span className="text-[var(--muted)]">Fix: </span>
                        {state.insight?.fixes[f.title] ?? f.fix}
                      </p>
                      <button
                        className="btn mt-3"
                        onClick={() => runAction(
                          () => post({ action: "push-rule", findingId: f.id }),
                          "Virtual patch activated for the built-in demo endpoint.",
                        )}
                        disabled={f.pushed}
                      >
                        {f.pushed ? "Rule pushed to GUARDIAN" : "Push rule to GUARDIAN"}
                      </button>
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
              <h1 className="text-xl font-semibold tracking-tight">GUARDIAN request monitor</h1>
              <p className="mt-1.5 text-sm text-[var(--muted)]">
                Review local requests and virtual patches for the built-in demo targets. No external WAF is connected.
              </p>
              <div className="mt-4 flex gap-2">
                <button
                  className={`btn ${state.mode === "auto" ? "btn-primary" : ""}`}
                  onClick={() => runAction(
                    () => post({ action: "mode", mode: "auto" }),
                    "GUARDIAN set to auto-block for the built-in demo routes.",
                  )}
                >
                  Auto-Block
                </button>
                <button
                  className={`btn ${state.mode === "approval" ? "btn-primary" : ""}`}
                  onClick={() => runAction(
                    () => post({ action: "mode", mode: "approval" }),
                    "GUARDIAN set to admin approval for the built-in demo routes.",
                  )}
                >
                  Admin Approval
                </button>
              </div>
              <div className="mt-4 text-xs text-[var(--muted)]">
                Active virtual rules on demo endpoints: <span className="mono text-[var(--text)]">{state.rules.length}</span>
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
                            HUNTERX virtual patch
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
                            onClick={() => runAction(
                              () => post({ action: "approve-block", eventId: event.id }),
                              "Request marked blocked by an administrator.",
                            )}
                          >
                            Approve Block
                          </button>
                          <button
                            className="btn"
                            onClick={() => runAction(
                              () => post({ action: "allow-once", eventId: event.id }),
                              "Held request allowed once through the demo handler.",
                            )}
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
                      <button className="btn" onClick={() => runAction(
                        () => post({ action: "approve", pendingId: p.id }),
                        "Virtual patch approved for the demo routes.",
                      )}>
                        Approve
                      </button>
                      <button className="btn btn-danger" onClick={() => runAction(
                        () => post({ action: "reject", pendingId: p.id }),
                        "Virtual patch proposal rejected.",
                      )}>
                        Reject
                      </button>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="hx-panel panel p-6">
              <h2 className="text-sm font-semibold">Request log</h2>
              {state.events.length === 0 ? (
                <div className="mt-3 rounded-2xl border border-[var(--line)] bg-gradient-to-br from-white to-[#f2faf5] p-4">
                  <div className="flex items-center justify-between gap-3">
                    <span className="inline-flex items-center gap-2 rounded-full border border-emerald-200 bg-emerald-50 px-3 py-1.5 text-xs font-semibold text-emerald-800">
                      <span className="hx-active-status-dot" aria-hidden="true" />
                      Ready for local demo requests
                    </span>
                    <span className="text-[10px] font-medium uppercase tracking-[0.12em] text-[var(--muted)]">GUARDIAN demo protection</span>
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
                    No local request events yet. Use the simulator below to send a test request to a built-in demo target.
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
              {state.insight && (
                <div className="mt-4 rounded-xl border border-[var(--line)] bg-[var(--panel-2)] p-3.5">
                  <div className="flex items-center gap-2">
                    <span className="text-xs font-semibold">Latest AI insight</span>
                    <span className="rounded-full border border-amber-200 bg-amber-50 px-2 py-0.5 text-[10px] font-medium text-amber-800">
                      {state.insight.source === "gemini" ? "Gemini live" : "offline fallback"}
                    </span>
                  </div>
                  <p className="mt-1.5 text-xs leading-relaxed text-[var(--muted)]">
                    {state.insight.summary}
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

      {tab === "guardian" && (
      <div className="hx-sim fixed inset-x-0 bottom-0 z-30 border-t border-[var(--line)] bg-[var(--panel)]/95 backdrop-blur">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center gap-3 py-3 px-5 sm:pl-32">
          <div className="mr-1">
            <div className="text-xs font-semibold">Built-in attack simulator</div>
            <div className="text-[11px] text-[var(--muted)]">Simulated requests · local demo targets only</div>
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
          <button className="btn ml-auto" onClick={() => runAction(
            () => post({ action: "reset" }),
            "Local demo state reset.",
          )}>
            Reset
          </button>
        </div>
      </div>
      )}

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
