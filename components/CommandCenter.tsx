"use client";

import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { gsap } from "gsap";
import { useGSAP } from "@gsap/react";
import type { AttackKind, State } from "@/lib/store";

gsap.registerPlugin(useGSAP);

type Tab = "hunter" | "guardian" | "intel";

type HeaderCheckResult = {
  url: string;
  statusCode: number;
  score: { present: number; total: number };
  headers: { name: string; value: string | null; present: boolean }[];
};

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
  const [authorized, setAuthorized] = useState(false);
  const [headerUrl, setHeaderUrl] = useState("");
  const [headerResult, setHeaderResult] = useState<HeaderCheckResult | null>(null);
  const [headerError, setHeaderError] = useState<string | null>(null);
  const [headerBusy, setHeaderBusy] = useState(false);
  const root = useRef<HTMLDivElement>(null);
  const toastRef = useRef<HTMLDivElement>(null);

  const refresh = useCallback(async () => {
    const res = await fetch("/api/state", { cache: "no-store" });
    const next = (await res.json()) as State;
    setState(next);
    return next;
  }, []);

  useEffect(() => {
    refresh();
  }, [refresh]);

  const post = useCallback(
    async (body: Record<string, unknown>) => {
      const res = await fetch("/api/state", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
      });
      setState(await res.json());
    },
    [],
  );

  useGSAP(
    () => {
      const tl = gsap.timeline({ defaults: { ease: "power3.out" } });
      tl.from(".hx-header", { y: -18, autoAlpha: 0, duration: 0.5 })
        .from(".hx-panel", { y: 22, autoAlpha: 0, duration: 0.55, stagger: 0.08 }, "-=0.25")
        .from(".hx-sim", { y: 40, autoAlpha: 0, duration: 0.5 }, "-=0.3");
    },
    { scope: root },
  );

  useEffect(() => {
    if (!toast || !toastRef.current) return;
    gsap.fromTo(
      toastRef.current,
      { y: 14, autoAlpha: 0 },
      { y: 0, autoAlpha: 1, duration: 0.3, ease: "power2.out" },
    );
  }, [toast]);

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
          for (let i = 0; i < 4; i++) {
            const res = await fetch("/api/target/login", {
              method: "POST",
              headers: { "content-type": "application/json" },
              body: JSON.stringify({ username: "admin", password: `guess${i}` }),
            });
            const data = await res.json();
            if (data.pending) held += 1;
            else if (data.blocked) blocked += 1;
          }
          setToast(
            held > 0
              ? `GUARDIAN held ${held} brute-force request${held === 1 ? "" : "s"} for admin approval.`
              : blocked > 0
                ? `GUARDIAN blocked ${blocked} brute-force request${blocked === 1 ? "" : "s"}.`
                : "Brute-force sent 4 password guesses — no lockout.",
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
      await post({ action: "scan" });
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
        body: JSON.stringify({ url: headerUrl }),
      });
      const data = (await response.json()) as HeaderCheckResult & { error?: string };
      if (!response.ok) {
        setHeaderError(data.error ?? "The header check failed. Verify the URL and try again.");
        return;
      }
      setHeaderResult(data);
    } catch {
      setHeaderError("Could not read the header-check response. Please try again.");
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
      "## Vulnerabilities",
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

  return (
    <div ref={root} className="min-h-screen pb-32">
      <header className="hx-header sticky top-0 z-20 border-b border-[var(--line)] bg-[var(--bg)]/90 backdrop-blur">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center gap-4 px-5 py-3">
          <div className="flex items-center gap-2.5">
            <span className="grid h-8 w-8 place-items-center rounded-lg bg-[var(--accent)] text-sm font-bold text-[#1a1206]">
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

          <div className="ml-auto flex items-center gap-3">
            <div className="text-right leading-tight">
              <div className="text-[11px] text-[var(--muted)]">Security Score</div>
              <div className="mono text-lg font-semibold" style={{ color: scoreTone }}>
                {state.score}
                <span className="text-xs text-[var(--muted)]">/100</span>
              </div>
            </div>
            <div className="h-9 w-1.5 overflow-hidden rounded-full bg-[var(--line)]">
              <div
                className="w-full rounded-full transition-all duration-500"
                style={{ height: `${state.score}%`, background: scoreTone, marginTop: `${100 - state.score}%` }}
              />
            </div>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-6xl px-5 py-6">
        {tab === "hunter" && (
          <section className="grid gap-4 md:grid-cols-[1.1fr_0.9fr]">
            <div className="hx-panel panel p-5">
              <h1 className="text-xl font-semibold tracking-tight">Scan your targets</h1>
              <p className="mt-1.5 max-w-md text-sm text-[var(--muted)]">
                HUNTER checks the built-in endpoints for SQL injection, XSS and weak headers, then writes a plain-English fix report.
              </p>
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
                <div className="mono rounded-lg border border-[var(--line)] bg-[var(--panel-2)] px-3 py-2">
                  POST /api/target/login
                </div>
                <div className="mono rounded-lg border border-[var(--line)] bg-[var(--panel-2)] px-3 py-2">
                  GET /api/target/search
                </div>
              </div>
              <div className="mt-4 rounded-xl border border-[var(--line)] bg-[var(--panel-2)] p-3.5">
                <h2 className="text-sm font-semibold">Live External Domain Header Check</h2>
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
                    className="min-w-0 flex-1 rounded-lg border border-[var(--line)] bg-[var(--bg)] px-3 py-2 text-sm text-[var(--text)] placeholder:text-[var(--muted)] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--accent)]"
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
                  <p className="mt-2 text-xs text-[#ffb4b4]" role="alert">{headerError}</p>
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
                            <span className={header.present ? "text-[var(--ok)]" : "text-[#ffb4b4]"}>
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
                    <span className="rounded-md bg-[var(--panel)] px-1.5 py-0.5 text-[10px] text-[var(--muted)]">
                      {state.insight.source === "gemini" ? "Gemini live" : "offline fallback"}
                    </span>
                  </div>
                  <p className="mt-1.5 text-xs leading-relaxed text-[var(--muted)]">
                    {state.insight.summary}
                  </p>
                </div>
              )}
            </div>

            <div className="hx-panel panel p-5">
              <h2 className="text-sm font-semibold">Findings</h2>
              {state.findings.length === 0 ? (
                <p className="mt-2 text-sm text-[var(--muted)]">
                  No scan yet. Run a scan to see what HUNTER finds.
                </p>
              ) : (
                <ul className="mt-3 space-y-3">
                  {state.findings.map((f) => (
                    <li key={f.id} className="rounded-xl border border-[var(--line)] bg-[var(--panel-2)] p-3.5">
                      <div className="flex items-start justify-between gap-3">
                        <div>
                          <div className="text-sm font-medium">{f.title}</div>
                          <div className="mono mt-0.5 text-[11px] text-[var(--muted)]">{f.endpoint}</div>
                        </div>
                        <span
                          className="rounded-md px-2 py-0.5 text-[11px] font-medium"
                          style={{
                            background: f.severity === "critical" ? "#3a1414" : f.severity === "high" ? "#3a2a14" : "#1d2a22",
                            color: f.severity === "critical" ? "#ffb4b4" : f.severity === "high" ? "#ffd08a" : "#9be7c4",
                          }}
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
                        onClick={() => post({ action: "push-rule", findingId: f.id })}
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
            <div className="hx-panel panel p-5">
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
                          <span className="rounded-md bg-[var(--panel)] px-2 py-0.5 text-[10px] font-medium text-[var(--accent)]">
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

            <div className="hx-panel panel p-5">
              <h2 className="text-sm font-semibold">Live request log</h2>
              {state.events.length === 0 ? (
                <p className="mt-2 text-sm text-[var(--muted)]">
                  Nothing yet. Use the Attack Simulator below to send a test attack.
                </p>
              ) : (
                <ul className="mt-3 space-y-2">
                  {state.events.map((e) => (
                    <li key={e.id} className="rounded-lg border border-[var(--line)] bg-[var(--panel-2)] p-3">
                      <div className="flex items-center justify-between gap-2">
                        <span className="mono text-[11px] text-[var(--muted)]">{e.endpoint}</span>
                        <span
                          className="rounded-md px-2 py-0.5 text-[11px] font-medium"
                          style={{
                            background:
                              e.status === "pending"
                                ? "#302814"
                                : e.status === "blocked"
                                  ? "#1d2a22"
                                  : "#3a1414",
                            color:
                              e.status === "pending"
                                ? "#ffd08a"
                                : e.status === "blocked"
                                  ? "#9be7c4"
                                  : "#ffb4b4",
                          }}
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
            <div className="hx-panel panel p-5 md:col-span-2">
              <h1 className="text-xl font-semibold tracking-tight">AI Intelligence</h1>
              <p className="mt-1.5 text-sm text-[var(--muted)]">
                Plain-English explanations of what each attack does and why it matters.
              </p>
              {state.insight && (
                <div className="mt-4 rounded-xl border border-[var(--line)] bg-[var(--panel-2)] p-3.5">
                  <div className="flex items-center gap-2">
                    <span className="text-xs font-semibold">Latest AI insight</span>
                    <span className="rounded-md bg-[var(--panel)] px-1.5 py-0.5 text-[10px] text-[var(--muted)]">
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

            <div className="hx-panel panel p-5">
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

      <div className="hx-sim fixed inset-x-0 bottom-0 z-30 border-t border-[var(--line)] bg-[var(--panel)]/95 backdrop-blur">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center gap-3 py-3 pl-32 pr-5">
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

      {toast && (
        <div
          ref={toastRef}
          role="status"
          className="fixed bottom-24 left-1/2 z-40 -translate-x-1/2 rounded-xl border border-[var(--line)] bg-[var(--panel-2)] px-4 py-2.5 text-sm shadow-xl"
        >
          {toast}
        </div>
      )}
    </div>
  );
}
