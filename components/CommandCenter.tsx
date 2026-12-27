"use client";

import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import Link from "next/link";
import { gsap } from "gsap";
import { useGSAP } from "@gsap/react";
import {
  createExternalHeaderFinding,
  HEADER_REMEDIATIONS,
} from "@/lib/external-header-findings";
import type { V2Config } from "@/lib/v2-config";
import type { AdminSessionMetadata, AttackKind, Finding, State } from "@/lib/store";

gsap.registerPlugin(useGSAP);

type Tab = "hunter" | "guardian" | "intel";
type NavigationItem = "overview" | "guardian" | "external";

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
  { id: "hunter", label: "Findings & AI Remediation" },
  { id: "guardian", label: "GUARDIAN WAF & Approval Queue" },
  { id: "intel", label: "Live Request Log & Attack Test" },
];

const ATTACKS: { kind: AttackKind; label: string; hint: string }[] = [
  { kind: "sqli", label: "Test SQLi Payload", hint: "Send a controlled SQL injection to the built-in login target" },
  { kind: "xss", label: "Test XSS Payload", hint: "Send a controlled XSS payload to the built-in search target" },
  { kind: "bruteforce", label: "Test Brute-Force Limit", hint: "Send six controlled login attempts to verify rate limiting" },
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
  adminSession: null,
  loginHistory: [],
};

function BrandMark({ className = "h-8 w-8" }: { className?: string }) {
  return (
    <svg
      className={className}
      viewBox="0 0 36 36"
      fill="none"
      aria-hidden="true"
    >
      <rect x="1" y="1" width="34" height="34" rx="10" fill="#18181b" />
      <path d="M18 6.5 28 10v7.4c0 6.1-3.9 10.5-10 13.3-6.1-2.8-10-7.2-10-13.3V10l10-3.5Z" stroke="#f0a020" strokeWidth="1.5" />
      <circle cx="18" cy="17.5" r="5.2" stroke="#fffdf9" strokeWidth="1.3" />
      <path d="M18 12.3v10.4M12.8 17.5h10.4M18 17.5l5-5" stroke="#fffdf9" strokeWidth="1.1" strokeLinecap="round" />
      <circle cx="23" cy="12.5" r="1.5" fill="#f0a020" />
    </svg>
  );
}

function Icon({
  name,
  className = "h-4 w-4",
}: {
  name: "overview" | "guardian" | "external" | "settings" | "export" | "reset" | "menu";
  className?: string;
}) {
  return (
    <svg
      className={className}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.7"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      {name === "overview" && <><rect x="3.5" y="4" width="7" height="7" rx="1.5" /><rect x="13.5" y="4" width="7" height="7" rx="1.5" /><rect x="3.5" y="14" width="7" height="6" rx="1.5" /><rect x="13.5" y="14" width="7" height="6" rx="1.5" /></>}
      {name === "guardian" && <><path d="M12 3 20 6.5v5.2c0 4.5-3.2 7.6-8 9.8-4.8-2.2-8-5.3-8-9.8V6.5L12 3Z" /><path d="m8.5 12.3 2.2 2.2 4.8-5" /></>}
      {name === "external" && <><circle cx="10.5" cy="10.5" r="6.5" /><path d="m15.5 15.5 5 5M4 10.5h13M10.5 4c1.7 1.8 2.5 4 2.5 6.5s-.8 4.7-2.5 6.5" /></>}
      {name === "settings" && <><circle cx="12" cy="12" r="3" /><path d="m19.4 15 .1.1 1.2 1-1.2 2.1-1.5-.5a7.8 7.8 0 0 1-1.7 1l-.3 1.6h-2.4l-.3-1.6a7.8 7.8 0 0 1-1.7-1l-1.5.5-1.2-2.1 1.2-1a7.5 7.5 0 0 1 0-2l-1.2-1 1.2-2.1 1.5.5a7.8 7.8 0 0 1 1.7-1l.3-1.6h2.4l.3 1.6a7.8 7.8 0 0 1 1.7 1l1.5-.5 1.2 2.1-1.2 1a7.5 7.5 0 0 1 0 2Z" transform="translate(-1.5 -1.5)" /></>}
      {name === "export" && <><path d="M12 3v12m-4-4 4 4 4-4" /><path d="M5 16v4h14v-4" /></>}
      {name === "reset" && <><path d="M3.5 11a8.5 8.5 0 1 1 2.2 5.7" /><path d="M3.5 5v6h6" /></>}
      {name === "menu" && <><path d="M4 7h16M4 12h16M4 17h16" /></>}
    </svg>
  );
}

function formatTime(timestamp: number) {
  return new Date(timestamp).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

export default function CommandCenter() {
  const [state, setState] = useState<State>(EMPTY);
  const [tab, setTab] = useState<Tab>("hunter");
  const [activeNavigation, setActiveNavigation] = useState<NavigationItem>("overview");
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [busy, setBusy] = useState<string | null>(null);
  const [toast, setToast] = useState<string | null>(null);
  const [adminAuthenticated, setAdminAuthenticated] = useState(false);
  const [adminSession, setAdminSession] = useState<AdminSessionMetadata | null>(null);
  const [adminAuthChecking, setAdminAuthChecking] = useState(true);
  const [passport, setPassport] = useState<V2Config["passport"] | null>(null);
  const [authorized, setAuthorized] = useState(false);
  const [headerUrl, setHeaderUrl] = useState("");
  const [headerResult, setHeaderResult] = useState<HeaderCheckResult | null>(null);
  const [externalHeaderFindings, setExternalHeaderFindings] = useState<Finding[]>([]);
  const [headerError, setHeaderError] = useState<string | null>(null);
  const [headerBusy, setHeaderBusy] = useState(false);
  const root = useRef<HTMLDivElement>(null);
  const toastRef = useRef<HTMLDivElement>(null);
  const hasAnimatedTabRef = useRef(false);
  const animatedFindingIds = useRef(new Set<string>());
  const animatedEventIds = useRef(new Set<string>());

  const refresh = useCallback(async () => {
    const response = await fetch("/api/state", { cache: "no-store" });
    const next = (await response.json()) as State;
    setState(next);
    return next;
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  useEffect(() => {
    let active = true;
    void fetch("/api/v2/settings", { cache: "no-store" })
      .then(async (response) => {
        if (!response.ok) throw new Error("Permission Passport status request failed.");
        return (await response.json()) as V2Config;
      })
      .then((config) => {
        if (active) setPassport(config.passport);
      })
      .catch(() => {
        if (active) setToast("Could not load the Permission Passport status.");
      });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (window.location.hash === "#guardian") {
      setActiveNavigation("guardian");
      setTab("guardian");
    }
  }, []);

  useEffect(() => {
    let active = true;
    void fetch("/api/admin/session", { cache: "no-store" })
      .then(async (response) => {
        if (!response.ok) throw new Error("Session status request failed.");
        return (await response.json()) as {
          authenticated: boolean;
          session: AdminSessionMetadata | null;
        };
      })
      .then(({ authenticated, session }) => {
        if (active) {
          setAdminAuthenticated(authenticated);
          setAdminSession(session);
          void refresh();
        }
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
  }, [refresh]);

  const post = useCallback(
    async (body: Record<string, unknown>) => {
      if (!adminAuthenticated) {
        window.location.assign("/login");
        return;
      }

      const response = await fetch("/api/state", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
      });
      const data = (await response.json()) as State & { error?: string };
      if (!response.ok) {
        if (response.status === 401) {
          setAdminAuthenticated(false);
          setAdminSession(null);
          window.location.assign("/login");
        }
        setToast(data.error ?? "HUNTERX could not update state.");
        return;
      }
      setState(data);
    },
    [adminAuthenticated],
  );

  const signOut = useCallback(async () => {
    try {
      const response = await fetch("/api/admin/session", { method: "DELETE" });
      const data = (await response.json()) as { error?: string };
      if (!response.ok) {
        setToast(data.error ?? "Could not end the admin session.");
        return;
      }
      setAdminAuthenticated(false);
      setAdminSession(null);
      await refresh();
      setToast("Signed out.");
    } catch {
      setToast("Could not end the admin session. Please try again.");
    }
  }, [refresh]);

  useGSAP(
    () => {
      const isTabChange = hasAnimatedTabRef.current;
      hasAnimatedTabRef.current = true;
      if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;
      gsap.fromTo(
        isTabChange ? ".hx-ops-content" : ".hx-animate",
        { y: 6, autoAlpha: 0 },
        {
          y: 0,
          autoAlpha: 1,
          duration: 0.3,
          stagger: 0.04,
          ease: "power2.out",
          clearProps: "transform,opacity,visibility",
        },
      );
    },
    { scope: root, dependencies: [tab], revertOnUpdate: true },
  );

  useGSAP(
    () => {
      const selector = tab === "hunter" ? ".hx-finding-item" : tab === "intel" ? ".hx-event-item" : null;
      if (!selector || !root.current) return;
      const seenIds = tab === "hunter" ? animatedFindingIds.current : animatedEventIds.current;
      const newItems = Array.from(root.current.querySelectorAll<HTMLElement>(selector)).filter((item) => {
        const id = item.dataset.entryId;
        if (!id || seenIds.has(id)) return false;
        seenIds.add(id);
        return true;
      });
      if (newItems.length > 0) {
        gsap.from(newItems, { y: 6, autoAlpha: 0, duration: 0.3, stagger: 0.04, ease: "power2.out" });
      }
    },
    { scope: root, dependencies: [tab, state.findings, externalHeaderFindings, state.events] },
  );

  useEffect(() => {
    if (!toast || !toastRef.current) return;
    gsap.fromTo(
      toastRef.current,
      { y: 6, autoAlpha: 0 },
      { y: 0, autoAlpha: 1, duration: 0.3, ease: "power2.out" },
    );
  }, [toast]);

  const launch = useCallback(
    async (kind: AttackKind) => {
      setBusy(kind);
      try {
        if (kind === "sqli") {
          const response = await fetch("/api/target/login", {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ username: "admin' OR '1'='1", password: "x" }),
          });
          const data = await response.json();
          setToast(
            data.pending
              ? "GUARDIAN held the SQL injection for admin approval."
              : data.blocked
                ? "GUARDIAN blocked the SQL injection."
                : "SQL injection succeeded — logged in as admin.",
          );
        } else if (kind === "xss") {
          const response = await fetch(
            "/api/target/search?q=" + encodeURIComponent("<script>alert('xss')</script>"),
          );
          const data = await response.json().catch(() => ({ blocked: false }));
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
          for (let index = 0; index < 6; index++) {
            const response = await fetch("/api/target/login", {
              method: "POST",
              headers: { "content-type": "application/json" },
              body: JSON.stringify({ username: "admin", password: `guess${index}` }),
            });
            const data = await response.json();
            if (data.pending) held += 1;
            else if (data.blocked) {
              blocked += 1;
              if (response.status === 429) rateLimited += 1;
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
          void post({ action: "explain-event", eventId: latest.id });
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
      await post({ action: "scan" });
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

  const findings = [...externalHeaderFindings, ...state.findings];
  const headerRemediation = headerResult?.missingHeaders.length
    ? createHeaderRemediationSnippets(headerResult.missingHeaders)
    : null;
  const isRuleActive = (finding: Finding) =>
    finding.pushed ||
    state.rules.includes(finding.rule) ||
    /mitigated|protected/i.test(finding.title);
  const openFindings = findings.filter(
    (finding) => finding.severity !== "low" && !isRuleActive(finding),
  ).length;
  const blockedCount = state.events.filter((event) => event.blocked).length;
  const rateLimitedCount = state.events.filter((event) =>
    /rate.?limit|five failed attempts/i.test(`${event.note} ${event.payload}`),
  ).length;
  const modeLabel =
    state.mode === "auto" ? "Auto-Block 403" : state.mode === "approval" ? "Approval 202" : "Monitoring";
  const postureDelta = state.score - 42;
  const displayedInsight = state.insight;
  const passportVerified = Boolean(
    passport?.active && passport.ownerHandle.trim() && passport.consentTokenId.trim(),
  );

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
        : findings.flatMap((finding) => {
            const external = finding.id.startsWith("external-header:");
            return [
              `### ${finding.title} (${finding.severity})`,
              "",
              `- Endpoint: \`${finding.endpoint}\``,
              `- What it means: ${finding.plain}`,
              `- Fix: ${finding.fix}`,
              ...(external
                ? ["- Target: external (advisory only)"]
                : [`- WAF rule: \`${finding.rule}\``, `- Pushed to GUARDIAN: ${finding.pushed ? "yes" : "no"}`]),
              "",
            ];
          })),
      "## Active WAF Rules",
      "",
      ...(state.rules.length === 0 ? ["No active rules."] : state.rules.map((rule) => `- \`${rule}\``)),
      "",
    ];
    const blob = new Blob([lines.join("\n")], { type: "text/markdown;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `hunterx-report-${new Date().toISOString().slice(0, 10)}.md`;
    anchor.click();
    URL.revokeObjectURL(url);
  }, [findings, state]);

  const navigate = (destination: NavigationItem) => {
    setActiveNavigation(destination);
    setMobileNavOpen(false);
    if (destination === "guardian") setTab("guardian");
    if (destination === "overview" || destination === "external") setTab("hunter");
    if (destination === "external") {
      window.setTimeout(() => {
        document.getElementById("external-header-inspector")?.scrollIntoView({ behavior: "smooth", block: "start" });
      }, 0);
    } else {
      window.scrollTo({ top: 0, behavior: "smooth" });
    }
  };

  const eventVerdict = (event: State["events"][number]) => {
    if (event.status === "pending") return 202;
    if (event.blocked && /rate.?limit|five failed attempts/i.test(`${event.note} ${event.payload}`)) return 429;
    if (event.blocked) return 403;
    return event.endpoint === "/api/target/login" && event.kind !== "sqli" ? 401 : 200;
  };

  const sidebar = (
    <>
      <div className="hx-brand">
        <BrandMark />
        <div className="min-w-0">
          <div className="hx-brand-name">HUNTERX</div>
          <span className="hx-version">v2.0 Enterprise</span>
        </div>
      </div>
      <div className="hx-nav-heading">WORKSPACE</div>
      <nav className="hx-nav" aria-label="Workspace navigation">
        <button
          type="button"
          className={`hx-nav-item ${activeNavigation === "overview" ? "is-active" : ""}`}
          onClick={() => navigate("overview")}
        >
          <Icon name="overview" />
          <span>Overview &amp; Scanner</span>
        </button>
        <button
          type="button"
          className={`hx-nav-item ${activeNavigation === "guardian" ? "is-active" : ""}`}
          onClick={() => navigate("guardian")}
        >
          <Icon name="guardian" />
          <span>GUARDIAN WAF &amp; Traffic</span>
          {state.pendingApprovals.length + state.pending.length > 0 && (
            <span className="hx-nav-count">{state.pendingApprovals.length + state.pending.length}</span>
          )}
        </button>
        <button
          type="button"
          className={`hx-nav-item ${activeNavigation === "external" ? "is-active" : ""}`}
          onClick={() => navigate("external")}
        >
          <Icon name="external" />
          <span>External Domain Audit</span>
        </button>
        <Link className="hx-nav-item" href="/settings">
          <Icon name="settings" />
          <span>Platform Settings</span>
        </Link>
      </nav>
      <div className="hx-sidebar-bottom">
        <div className="hx-passport">
          <div className="hx-passport-title">
            <Icon name="guardian" />
            <span>Permission Passport</span>
          </div>
          <div className="hx-passport-scope"><span>Scope</span><code>{passport?.authorizedDomain ?? "Checking…"}</code></div>
          <div className="hx-passport-scope"><span>Rate limit</span><code>{passport ? `${passport.rateLimitRpm} RPM` : "—"}</code></div>
          <div className={`hx-passport-state ${passport?.active ? "" : "is-inactive"}`}>
            <span className="hx-status-dot" />{passport ? (passportVerified ? "Passport Active" : "Passport Incomplete") : "Loading Passport"}
          </div>
        </div>
        <div className="hx-operator">
          <span className="hx-avatar" aria-hidden="true">SA</span>
          <span className="min-w-0 flex-1">
            <span className="hx-operator-name">{adminAuthenticated ? adminSession?.operatorName ?? "security-admin" : "Operator"}</span>
            <span className="hx-operator-role">{adminAuthenticated ? "Workspace admin" : "Not signed in"}</span>
          </span>
          {adminAuthenticated ? (
            <button type="button" className="hx-signout" onClick={() => void signOut()}>Sign out</button>
          ) : (
            <Link href="/login" className="hx-signin" aria-busy={adminAuthChecking}>Admin sign in</Link>
          )}
        </div>
      </div>
    </>
  );

  return (
    <div ref={root} className="hx-app-shell">
      {mobileNavOpen && (
        <button
          type="button"
          className="hx-mobile-backdrop"
          aria-label="Close navigation"
          onClick={() => setMobileNavOpen(false)}
        />
      )}
      <aside className={`hx-sidebar ${mobileNavOpen ? "is-open" : ""}`}>{sidebar}</aside>
      <div className="hx-workspace">
        <header className="hx-topbar hx-header">
          <div className="hx-topbar-left">
            <button
              type="button"
              className="hx-menu-button"
              onClick={() => setMobileNavOpen((open) => !open)}
              aria-label="Toggle navigation"
              aria-expanded={mobileNavOpen}
            >
              <Icon name="menu" />
            </button>
            <div className="hx-breadcrumb"><span>Workspace</span><span aria-hidden="true">/</span><strong>Security Command Center</strong></div>
            <div className="hx-engine-status"><span className="hx-status-dot" /> Engine Online <span className="hx-engine-divider">•</span> HTTP Probes Ready</div>
          </div>
          <div className="hx-topbar-actions">
            <div className="hx-posture-pill">
              <span>Posture</span>
              <strong className="mono">{state.score}<small>/100</small></strong>
              <span className="hx-mini-progress"><i style={{ width: `${Math.min(100, Math.max(0, state.score))}%` }} /></span>
            </div>
            <button type="button" className="btn hx-header-action" onClick={exportReport}>
              <Icon name="export" /> <span>Export Report (.md)</span>
            </button>
            <button type="button" className="btn hx-header-reset" onClick={() => void post({ action: "reset" })}>
              <Icon name="reset" /> <span>Reset Lab</span>
            </button>
          </div>
        </header>

        <main className="hx-main">
          <div className="hx-page-intro hx-animate">
            <div>
              <h1>Security Command Center</h1>
              <p>Assess authorized targets, review findings, and enforce protection from one workspace.</p>
            </div>
            <span className="hx-updated"><span className="hx-status-dot" /> Live state</span>
          </div>

          <section className="hx-kpis hx-animate" aria-label="Executive security telemetry">
            <article className="hx-kpi">
              <div className="hx-kpi-top"><span>Security Posture Score</span><Icon name="overview" /></div>
              <div className="hx-kpi-value mono">{state.score}<span> / 100</span></div>
              <div className="hx-kpi-foot">
                <span className={postureDelta >= 0 ? "hx-delta" : "hx-delta hx-delta-down"}>
                  {postureDelta >= 0 ? "+" : ""}{postureDelta} from baseline
                </span>
                <span>Current score</span>
              </div>
            </article>
            <article className="hx-kpi">
              <div className="hx-kpi-top"><span>Active Vulnerabilities</span><Icon name="external" /></div>
              <div className={`hx-kpi-value mono ${openFindings > 0 ? "is-danger" : "is-good"}`}>
                {openFindings}<span> Open</span>
              </div>
              <div className="hx-kpi-foot"><span>{openFindings === 0 ? "Verified" : "Needs remediation"}</span><span>{findings.length} total findings</span></div>
            </article>
            <article className="hx-kpi">
              <div className="hx-kpi-top"><span>GUARDIAN WAF Protection</span><Icon name="guardian" /></div>
              <div className="hx-kpi-value mono">{state.rules.length}<span> Rules Active</span></div>
              <div className="hx-kpi-foot"><span className="hx-mode-pill">{modeLabel}</span><span>Enforcement mode</span></div>
            </article>
            <article className="hx-kpi">
              <div className="hx-kpi-top"><span>Live Traffic &amp; Blocks</span><Icon name="overview" /></div>
              <div className="hx-kpi-value mono">{state.events.length}<span> Inspected</span></div>
              <div className="hx-kpi-foot"><span className="hx-block-count">{blockedCount} blocked · {rateLimitedCount} rate-limited</span><span>Recorded requests</span></div>
            </article>
          </section>

          <section className="hx-operations-grid">
            <div className="hx-scope-column">
              <section className="hx-card hx-animate" aria-labelledby="target-scope-title">
                <div className="hx-card-heading">
                  <div><h2 id="target-scope-title">Target scope</h2><p>Built-in endpoints authorized for active probes.</p></div>
                  <span className="hx-count-tag">2 endpoints</span>
                </div>
                <div className="hx-table-scroll">
                  <table className="hx-table hx-target-table">
                    <thead><tr><th>Method</th><th>Endpoint route</th><th>Protection status</th><th>Last probe</th></tr></thead>
                    <tbody>
                      {[
                        { method: "POST", route: "/api/target/login" },
                        { method: "GET", route: "/api/target/search" },
                      ].map((endpoint) => (
                        <tr key={endpoint.route}>
                          <td><span className={`hx-method ${endpoint.method === "POST" ? "is-post" : "is-get"}`}>{endpoint.method}</span></td>
                          <td><code>{endpoint.route}</code></td>
                          <td><span className={`hx-protection ${state.rules.some((rule) => state.findings.some((finding) => finding.rule === rule && finding.endpoint === endpoint.route)) ? "is-protected" : "is-ready"}`}><span />{state.rules.some((rule) => state.findings.some((finding) => finding.rule === rule && finding.endpoint === endpoint.route)) ? "WAF active" : "Probe ready"}</span></td>
                          <td className="hx-last-probe">{state.scans[0] ? formatTime(state.scans[0].at) : "Not scanned"}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </section>

              <section className="hx-card hx-scan-card hx-animate" aria-labelledby="scan-card-title">
                <div className="hx-card-heading">
                  <div><h2 id="scan-card-title">Authorized scan execution</h2><p>Active probes run only inside the verified Permission Passport scope.</p></div>
                  <span className={`hx-verified-badge ${passportVerified ? "" : "is-pending"}`}><span className="hx-status-dot" />{passportVerified ? "Passport verified" : passport ? "Passport incomplete" : "Passport loading"}</span>
                </div>
                <label className="hx-consent-row">
                  <input type="checkbox" checked={authorized} onChange={(event) => setAuthorized(event.currentTarget.checked)} />
                  <span><strong>Owner consent confirmed</strong><small>I am authorized to assess this website and its listed endpoints.</small></span>
                </label>
                <button
                  type="button"
                  className="btn btn-primary hx-scan-submit"
                  onClick={() => void runScan()}
                  disabled={busy === "scan" || !authorized}
                  title={authorized ? undefined : "Confirm owner authorization first"}
                >
                  {busy === "scan" ? "Running live probes…" : "Run Live HTTP Scan"}
                </button>
                <div className="hx-scan-meta"><span>HTTP · SQLi · XSS · security headers</span><Link href="/settings#passport">Manage scope <span aria-hidden="true">→</span></Link></div>
              </section>

              <section id="external-header-inspector" className="hx-card hx-external-card hx-animate" aria-labelledby="external-audit-title">
                <div className="hx-card-heading">
                  <div><h2 id="external-audit-title">External domain audit</h2><p>Read-only security header inspection for authorized public domains.</p></div>
                  <span className="hx-verified-badge"><span className="hx-status-dot" /> SSRF-safe pinned DNS</span>
                </div>
                <p className="hx-external-note">HEAD request with a GET fallback when needed. Resolved destination IP remains pinned.</p>
                <form onSubmit={checkHeaders} className="hx-domain-form" aria-busy={headerBusy}>
                  <label htmlFor="external-header-url" className="sr-only">Public domain URL</label>
                  <input
                    id="external-header-url"
                    type="text"
                    inputMode="url"
                    autoComplete="url"
                    required
                    placeholder="github.com or https://example.com"
                    value={headerUrl}
                    onChange={(event) => setHeaderUrl(event.currentTarget.value)}
                  />
                  <button type="submit" className="btn btn-primary" disabled={headerBusy || !authorized}>
                    {headerBusy ? "Inspecting…" : "Inspect"}
                  </button>
                </form>
                <div className="hx-domain-chips" role="group" aria-label="Example domains">
                  <span>Try</span>
                  {["github.com", "example.com", "cloudflare.com"].map((domain) => (
                    <button key={domain} type="button" onClick={() => void checkHeaderUrl(domain)} disabled={headerBusy || !authorized}>{domain}</button>
                  ))}
                </div>
                {!authorized && <p className="hx-inline-hint">Confirm owner authorization above to run an external check.</p>}
                {headerError && <p className="hx-alert" role="alert">{headerError}</p>}
                {headerResult && (
                  <div className="hx-header-result" aria-live="polite">
                    <div className="hx-result-summary">
                      <code>{headerResult.url}</code><span>HTTP {headerResult.statusCode}</span>
                      <strong className={headerResult.grade === "F" ? "is-danger" : "is-good"}>Grade {headerResult.grade}</strong>
                      <span>{headerResult.score.present}/{headerResult.score.total} headers</span>
                    </div>
                    {headerResult.poweredBy && <p className="hx-info-note">X-Powered-By is exposed ({headerResult.poweredBy}).</p>}
                    <ul className="hx-header-matrix">
                      {headerResult.headers.map((header) => (
                        <li key={header.name}>
                          <code>{header.name}</code>
                          <span className={header.present ? "is-good" : "is-danger"}>{header.present ? "Present" : "Missing"}</span>
                          {header.value && <small title={header.value}>{header.value}</small>}
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
                {headerResult && headerRemediation && (
                  <details className="hx-remediation-details">
                    <summary>View recommended header configuration</summary>
                    <p>Apply the missing headers in your application or web server configuration.</p>
                    <strong>next.config.ts</strong><pre><code>{headerRemediation.nextConfig}</code></pre>
                    <strong>Nginx</strong><pre><code>{headerRemediation.nginx}</code></pre>
                    {headerResult.missingHeaders.includes("Content-Security-Policy") && <small>Review the Content-Security-Policy against your site’s scripts and assets before deploying.</small>}
                  </details>
                )}
                {headerResult && <p className="hx-external-advisory">{headerResult.insight.summary}</p>}
              </section>
            </div>

            <section id="guardian" className="hx-card hx-operations-card hx-animate" aria-label="Security operations">
              <div className="hx-ops-header">
                <div><h2>Security operations</h2><p>Investigate findings, enforce WAF policy, and verify live traffic.</p></div>
                <span className="hx-ops-live"><span className="hx-status-dot" /> Monitoring</span>
              </div>
              <div className="hx-tabs" role="tablist" aria-label="Security operation views">
                {TABS.map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    role="tab"
                    aria-selected={tab === item.id}
                    aria-controls={`operations-panel-${item.id}`}
                    className={tab === item.id ? "is-active" : ""}
                    onClick={() => {
                      setTab(item.id);
                      setActiveNavigation(item.id === "hunter" ? "overview" : "guardian");
                    }}
                  >{item.label}</button>
                ))}
              </div>

              <div id={`operations-panel-${tab}`} role="tabpanel" className="hx-ops-content" key={tab}>
                {tab === "hunter" && (
                  <div className="hx-findings-view">
                    <div className="hx-advisory">
                      <span className="hx-advisory-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="m12 3 1.8 5.2L19 10l-5.2 1.8L12 17l-1.8-5.2L5 10l5.2-1.8L12 3Z" /><path d="m19 15 .8 2.2L22 18l-2.2.8L19 21l-.8-2.2L16 18l2.2-.8L19 15Z" /></svg></span>
                      <div>
                        <div className="hx-advisory-heading">Gemini AI Executive Advisory <span>{displayedInsight?.source === "gemini" ? "Gemini live" : "Offline analysis"}</span></div>
                        <p>{displayedInsight?.summary ?? "Run an authorized scan to receive a plain-language executive summary, prioritized risk context, and recommended remediation."}</p>
                      </div>
                    </div>
                    <div className="hx-section-title"><div><h3>Findings &amp; remediation</h3><span>{findings.length} recorded</span></div><span className="hx-severity-legend"><i className="is-critical" /> Critical <i className="is-high" /> High <i className="is-medium" /> Medium</span></div>
                    {findings.length === 0 ? (
                      <div className="hx-empty-state">
                        <BrandMark className="h-10 w-10" />
                        <strong>No findings yet</strong>
                        <p>Confirm the Permission Passport and run a live scan to inspect your target endpoints.</p>
                      </div>
                    ) : (
                      <ul className="hx-finding-list">
                        {findings.map((finding) => {
                          const active = isRuleActive(finding);
                          const external = finding.id.startsWith("external-header:");
                          const badge = active || finding.severity === "low" ? "MITIGATED" : finding.severity.toUpperCase();
                          const method = finding.endpoint.includes("/search") ? "GET" : "POST";
                          const statusMatch = finding.plain.match(/HTTP\s*(\d{3})|(\d{3})\s+HTML response/i);
                          const evidenceStatus = statusMatch?.[1] ?? statusMatch?.[2];
                          return (
                            <li key={finding.id} data-entry-id={finding.id} className="hx-finding-item">
                              <div className="hx-finding-heading">
                                <div><span className={`hx-severity-badge severity-${badge.toLowerCase()}`}>{badge}</span><h4>{finding.title}</h4></div>
                                <code>{finding.endpoint}</code>
                              </div>
                              <p>{finding.plain}</p>
                              <div className="hx-evidence"><span>HTTP probe evidence</span><code>{method} {finding.endpoint}{evidenceStatus ? ` · HTTP ${evidenceStatus}` : ""} · rule pattern {finding.rule}</code></div>
                              <p className="hx-fix-copy"><strong>{external && finding.severity === "low" ? "Status" : "Recommended fix"}:</strong> {external ? finding.fix : state.insight?.fixes[finding.title] ?? finding.fix}</p>
                              {external ? (
                                <span className="hx-readonly-tag">External target · advisory only</span>
                              ) : (
                                <button
                                  type="button"
                                  className={`btn ${active ? "hx-rule-active-button" : "hx-deploy-button"}`}
                                  onClick={() => void post({ action: "push-rule", findingId: finding.id })}
                                  disabled={active}
                                >{active ? "Rule Active in GUARDIAN ✓" : "Deploy Virtual Patch"}</button>
                              )}
                            </li>
                          );
                        })}
                      </ul>
                    )}
                    <div className="hx-history">
                      <div className="hx-section-title"><div><h3>Scan history</h3><span>{state.scans.length} recorded</span></div></div>
                      {state.scans.length === 0 ? <p>No scans recorded yet.</p> : (
                        <ul>{state.scans.map((scan) => <li key={scan.id}><time dateTime={new Date(scan.at).toISOString()}>{formatTime(scan.at)}</time><span>{scan.findings} findings</span><span>HTTP probe complete</span></li>)}</ul>
                      )}
                    </div>
                  </div>
                )}

                {tab === "guardian" && (
                  <div className="hx-guardian-view">
                    <div className="hx-policy-header">
                      <div><h3>Enforcement policy</h3><p>Select how matching requests are handled.</p></div>
                      <span className="hx-mode-pill">{modeLabel}</span>
                    </div>
                    <div className="hx-mode-switch" role="group" aria-label="GUARDIAN enforcement mode">
                      {[
                        { mode: "auto", label: "Auto-Block", detail: "HTTP 403" },
                        { mode: "approval", label: "Admin Approval", detail: "HTTP 202" },
                        { mode: "monitoring", label: "Monitoring", detail: "Observe only" },
                      ].map((option) => (
                        <button key={option.mode} type="button" className={state.mode === option.mode ? "is-active" : ""} aria-pressed={state.mode === option.mode} onClick={() => void post({ action: "mode", mode: option.mode })}>
                          <strong>{option.label}</strong><span>{option.detail}</span>
                        </button>
                      ))}
                    </div>
                    <div className="hx-section-title"><div><h3>Active WAF rules</h3><span>{state.rules.length} enforced</span></div><span className="hx-live-count">{state.rules.length} active</span></div>
                    {state.rules.length === 0 ? <div className="hx-inline-empty">No active rules. Deploy a virtual patch from a HUNTER finding to protect this scope.</div> : (
                      <div className="hx-table-scroll">
                        <table className="hx-table hx-rule-table">
                          <thead><tr><th>Rule pattern</th><th>Target</th><th>Source</th><th>Enforcement</th></tr></thead>
                          <tbody>{state.rules.map((rule, index) => {
                            const finding = state.findings.find((item) => item.rule === rule);
                            return <tr key={`${rule}-${index}`}><td><code>{rule}</code></td><td>{finding?.endpoint ?? "Built-in target"}</td><td>HUNTER</td><td><span className="hx-rule-state"><i /> Active</span></td></tr>;
                          })}</tbody>
                        </table>
                      </div>
                    )}
                    <div className="hx-approval-section">
                      <div className="hx-section-title"><div><h3>Pending approval queue</h3><span>{state.pendingApprovals.length + state.pending.length} awaiting review</span></div><span className="hx-http-code">HTTP 202</span></div>
                      {state.pendingApprovals.length + state.pending.length === 0 ? <div className="hx-inline-empty">No requests are waiting for administrator review.</div> : (
                        <div className="hx-approval-list">
                          {state.pendingApprovals.map((approval) => {
                            const event = state.events.find((item) => item.id === approval.eventId);
                            if (!event) return null;
                            return <div className="hx-approval-row" key={approval.eventId}><div><code>{event.endpoint}</code><small>{event.payload}</small></div><div><button type="button" className="btn btn-danger" onClick={() => void post({ action: "approve-block", eventId: event.id })}>Approve Block</button><button type="button" className="btn" onClick={() => void post({ action: "allow-once", eventId: event.id })}>Allow Once</button></div></div>;
                          })}
                          {state.pending.map((pending) => <div className="hx-approval-row" key={pending.id}><div><code>{pending.rule}</code><small>Pending virtual patch</small></div><div><button type="button" className="btn btn-danger" onClick={() => void post({ action: "approve", pendingId: pending.id })}>Approve</button><button type="button" className="btn" onClick={() => void post({ action: "reject", pendingId: pending.id })}>Reject</button></div></div>)}
                        </div>
                      )}
                    </div>
                  </div>
                )}

                {tab === "intel" && (
                  <div className="hx-traffic-view">
                    <div className="hx-traffic-heading"><div><h3>Live request log</h3><p>Requests recorded by the built-in target endpoints and GUARDIAN.</p></div><span className="hx-live-count"><i /> {state.events.length} inspected</span></div>
                    {state.events.length === 0 ? (
                      <div className="hx-inline-empty">No traffic has been recorded. Run a controlled verification below to populate this log.</div>
                    ) : (
                      <div className="hx-table-scroll">
                        <table className="hx-table hx-traffic-table">
                          <thead><tr><th>Time</th><th>Method</th><th>Path</th><th>Verdict</th><th>Rule matched</th></tr></thead>
                          <tbody>{state.events.map((event) => {
                            const verdict = eventVerdict(event);
                            const method = event.endpoint.includes("/search") ? "GET" : "POST";
                            const matchedRule = state.findings.find((finding) => finding.kind === event.kind && state.rules.includes(finding.rule))?.rule;
                            return <tr key={event.id} data-entry-id={event.id} className="hx-event-item"><td><time dateTime={new Date(event.at).toISOString()}>{formatTime(event.at)}</time></td><td><span className={`hx-method ${method === "POST" ? "is-post" : "is-get"}`}>{method}</span></td><td><code>{event.endpoint}</code></td><td><span className={`hx-verdict verdict-${verdict}`}>{verdict}</span></td><td><code className="hx-matched-rule">{matchedRule ?? "—"}</code>{event.ai && <small className="hx-event-explanation">{event.ai}</small>}</td></tr>;
                          })}</tbody>
                        </table>
                      </div>
                    )}
                    <div className="hx-traffic-toolbar">
                      <div><h3>Controlled traffic verification</h3><p>Test defensive behavior against the built-in targets.</p></div>
                      <div className="hx-attack-actions">
                        {ATTACKS.map((attack) => <button key={attack.kind} type="button" className="btn" title={attack.hint} onClick={() => void launch(attack.kind)} disabled={busy === attack.kind}>{busy === attack.kind ? "Sending…" : attack.label}</button>)}
                      </div>
                    </div>
                  </div>
                )}
              </div>
            </section>
          </section>
        </main>
      </div>
      {toast && <div ref={toastRef} role="status" className="hx-toast">{toast}</div>}
    </div>
  );
}
