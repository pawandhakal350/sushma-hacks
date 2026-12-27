"use client";

import Link from "next/link";
import { useCallback, useEffect, useState, type FormEvent } from "react";
import type { AdminSessionMetadata } from "@/lib/store";
import type { V2Config } from "@/lib/v2-config";

const ROUTES = ["/api/target/login", "/api/target/search"] as const;
const FIELD_CLASS =
  "mt-1.5 w-full rounded-xl border border-[var(--line)] bg-[#fffdf9] px-3 py-2.5 text-sm text-[var(--text)] outline-none transition focus:border-[#f0a020] focus:ring-2 focus:ring-[#f0a020]/20 disabled:cursor-not-allowed disabled:opacity-55";
const CARD_CLASS = "panel p-5 sm:p-6";

function ToggleField({
  id,
  label,
  description,
  checked,
  disabled,
  onChange,
}: {
  id: string;
  label: string;
  description: string;
  checked: boolean;
  disabled: boolean;
  onChange: (checked: boolean) => void;
}) {
  return (
    <label
      htmlFor={id}
      className="flex cursor-pointer items-start justify-between gap-5 rounded-xl border border-[var(--line)] bg-[#faf8f4] p-4"
    >
      <span>
        <span className="block text-sm font-medium text-[var(--text)]">{label}</span>
        <span className="mt-1 block max-w-[65ch] text-xs leading-5 text-[var(--muted)]">
          {description}
        </span>
      </span>
      <input
        id={id}
        type="checkbox"
        className="mt-1 h-4 w-4 shrink-0 accent-[#047857] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#f0a020]"
        checked={checked}
        disabled={disabled}
        onChange={(event) => onChange(event.currentTarget.checked)}
      />
    </label>
  );
}

function SettingsCard({
  id,
  title,
  description,
  children,
  className = "",
}: {
  id: string;
  title: string;
  description: string;
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <section id={id} className={`${CARD_CLASS} scroll-mt-24 ${className}`}>
      <div className="mb-5">
        <h2 className="text-lg font-semibold tracking-tight text-[var(--text)]">{title}</h2>
        <p className="mt-1 max-w-[65ch] text-sm leading-6 text-[var(--muted)]">{description}</p>
      </div>
      {children}
    </section>
  );
}

export default function SettingsPage() {
  const [config, setConfig] = useState<V2Config | null>(null);
  const [authenticated, setAuthenticated] = useState(false);
  const [session, setSession] = useState<AdminSessionMetadata | null>(null);
  const [loginHistory, setLoginHistory] = useState<AdminSessionMetadata[]>([]);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const loadSettings = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [settingsResponse, sessionResponse] = await Promise.all([
        fetch("/api/v2/settings", { cache: "no-store" }),
        fetch("/api/admin/session", { cache: "no-store" }),
      ]);
      if (!settingsResponse.ok) throw new Error("Could not load HUNTERX settings.");
      if (!sessionResponse.ok) throw new Error("Could not verify the administrator session.");
      const [settings, session] = await Promise.all([
        settingsResponse.json() as Promise<V2Config>,
        sessionResponse.json() as Promise<{
          authenticated: boolean;
          session: AdminSessionMetadata | null;
          loginHistory: AdminSessionMetadata[];
        }>,
      ]);
      setConfig(settings);
      setAuthenticated(session.authenticated);
      setSession(session.session);
      setLoginHistory(session.loginHistory);
    } catch (loadError) {
      setError(loadError instanceof Error ? loadError.message : "Settings could not be loaded.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadSettings();
  }, [loadSettings]);

  async function signOut() {
    setSaving(true);
    setError(null);
    try {
      const response = await fetch("/api/admin/session", { method: "DELETE" });
      const result = (await response.json()) as { error?: string };
      if (!response.ok) throw new Error(result.error ?? "Could not end the administrator session.");
      setAuthenticated(false);
      setSession(null);
      setLoginHistory([]);
      setNotice("Administrator session ended.");
    } catch (signOutError) {
      setError(signOutError instanceof Error ? signOutError.message : "Sign-out failed.");
    } finally {
      setSaving(false);
    }
  }

  async function saveSettings(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!config || !authenticated) return;

    setSaving(true);
    setError(null);
    setNotice(null);
    const patch = {
      workspace: config.workspace,
      appearance: config.appearance,
      passport: config.passport,
      guardian: {
        mode: config.guardian.mode,
        benignTrafficDryRun: config.guardian.benignTrafficDryRun,
      },
      scanner: {
        zapDaemonUrl: config.scanner.zapDaemonUrl,
        minimumConfidenceThreshold: config.scanner.minimumConfidenceThreshold,
        autoRetestAfterPatching: config.scanner.autoRetestAfterPatching,
      },
      ai: config.ai,
    };

    try {
      const response = await fetch("/api/v2/settings", {
        method: "PATCH",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(patch),
      });
      const result = (await response.json()) as V2Config & { error?: string };
      if (!response.ok) {
        if (response.status === 401) {
          setAuthenticated(false);
          setSession(null);
          setLoginHistory([]);
        }
        throw new Error(result.error ?? "HUNTERX could not save these settings.");
      }
      setConfig(result);
      setNotice("Settings saved to the local HUNTERX configuration.");
    } catch (saveError) {
      setError(saveError instanceof Error ? saveError.message : "Settings could not be saved.");
    } finally {
      setSaving(false);
    }
  }

  async function runAction(action: "snapshot" | "rollback" | "purge-history" | "reset-state") {
    if (!authenticated) return;
    if (action === "rollback" && !window.confirm("Restore the most recent GUARDIAN rule snapshot?")) {
      return;
    }
    if (
      action === "purge-history" &&
      !window.confirm("Permanently clear local request and scan activity?")
    ) {
      return;
    }
    if (
      action === "reset-state" &&
      !window.confirm("Reset all local HUNTERX activity, findings, and active rules?")
    ) {
      return;
    }

    setSaving(true);
    setError(null);
    setNotice(null);
    try {
      const response = await fetch("/api/v2/settings", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ action }),
      });
      const result = (await response.json()) as { config?: V2Config; error?: string };
      if (!response.ok) {
        if (response.status === 401) {
          setAuthenticated(false);
          setSession(null);
          setLoginHistory([]);
        }
        throw new Error(result.error ?? "The requested settings action failed.");
      }
      if (result.config) setConfig(result.config);
      setNotice(
        action === "snapshot"
          ? "GUARDIAN rollback snapshot captured."
          : action === "rollback"
            ? "GUARDIAN rules restored from the latest snapshot."
            : action === "purge-history"
              ? "Local request and scan history purged. Active rules were retained."
              : "Local HUNTERX activity, findings, and active rules reset.",
      );
    } catch (actionError) {
      setError(actionError instanceof Error ? actionError.message : "The requested action failed.");
    } finally {
      setSaving(false);
    }
  }

  const disabled = !authenticated || saving;
  if (loading) {
    return (
      <main className="grid min-h-screen place-items-center px-5 text-sm text-[var(--muted)]" role="status">
        Loading HUNTERX settings
      </main>
    );
  }

  return (
    <main className="hx-app-shell hx-settings-shell" data-grid-density={config?.appearance.gridDensity ?? "comfortable"}>
      <aside className="hx-sidebar">
        <Link href="/" className="hx-brand">
          <svg className="h-8 w-8" viewBox="0 0 36 36" fill="none" aria-hidden="true">
            <rect x="1" y="1" width="34" height="34" rx="10" fill="#18181b" />
            <path d="M18 6.5 28 10v7.4c0 6.1-3.9 10.5-10 13.3-6.1-2.8-10-7.2-10-13.3V10l10-3.5Z" stroke="#f0a020" strokeWidth="1.5" />
            <circle cx="18" cy="17.5" r="5.2" stroke="#fffdf9" strokeWidth="1.3" />
            <path d="M18 12.3v10.4M12.8 17.5h10.4M18 17.5l5-5" stroke="#fffdf9" strokeWidth="1.1" strokeLinecap="round" />
            <circle cx="23" cy="12.5" r="1.5" fill="#f0a020" />
          </svg>
          <span className="min-w-0">
            <span className="hx-brand-name block">HUNTERX</span>
            <span className="hx-version">v2.0 Enterprise</span>
          </span>
        </Link>
        <div className="hx-nav-heading">WORKSPACE</div>
        <nav className="hx-nav" aria-label="Workspace navigation">
          <Link href="/" className="hx-nav-item"><svg viewBox="0 0 24 24" className="h-4 w-4" fill="none" stroke="currentColor" strokeWidth="1.7" aria-hidden="true"><rect x="3.5" y="4" width="7" height="7" rx="1.5" /><rect x="13.5" y="4" width="7" height="7" rx="1.5" /><rect x="3.5" y="14" width="7" height="6" rx="1.5" /><rect x="13.5" y="14" width="7" height="6" rx="1.5" /></svg><span>Overview &amp; Scanner</span></Link>
          <Link href="/#guardian" className="hx-nav-item"><svg viewBox="0 0 24 24" className="h-4 w-4" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="M12 3 20 6.5v5.2c0 4.5-3.2 7.6-8 9.8-4.8-2.2-8-5.3-8-9.8V6.5L12 3Z" /><path d="m8.5 12.3 2.2 2.2 4.8-5" /></svg><span>GUARDIAN WAF &amp; Traffic</span></Link>
          <Link href="/#external-header-inspector" className="hx-nav-item"><svg viewBox="0 0 24 24" className="h-4 w-4" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><circle cx="10.5" cy="10.5" r="6.5" /><path d="m15.5 15.5 5 5M4 10.5h13" /></svg><span>External Domain Audit</span></Link>
          <Link href="/settings" className="hx-nav-item is-active" aria-current="page"><svg viewBox="0 0 24 24" className="h-4 w-4" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="3" /><path d="M19 13.5a7.3 7.3 0 0 0 0-3l1.6-1.2-1.6-2.8-1.9.6a7.3 7.3 0 0 0-2.6-1.5L14.2 3h-3.4l-.3 2.6a7.3 7.3 0 0 0-2.6 1.5L6 6.5 4.4 9.3 6 10.5a7.3 7.3 0 0 0 0 3l-1.6 1.2L6 17.5l1.9-.6a7.3 7.3 0 0 0 2.6 1.5l.3 2.6h3.4l.3-2.6a7.3 7.3 0 0 0 2.6-1.5l1.9.6 1.6-2.8L19 13.5Z" /></svg><span>Platform Settings</span></Link>
        </nav>
        <div className="hx-sidebar-bottom">
          <div className="hx-passport">
            <div className="hx-passport-title"><span className="hx-status-dot" />Permission Passport</div>
            <div className="hx-passport-scope"><span>Scope</span><code>{config?.passport.authorizedDomain ?? "localhost:3000"}</code></div>
            <div className="hx-passport-scope"><span>Rate limit</span><code>{config?.passport.rateLimitRpm ?? 60} RPM</code></div>
            <div className="hx-passport-state"><span className="hx-status-dot" />{config?.passport.active ? "Passport Active" : "Passport Inactive"}</div>
          </div>
          <div className="hx-operator">
            <span className="hx-avatar" aria-hidden="true">SA</span>
            <span className="min-w-0 flex-1">
              <span className="hx-operator-name">{session?.operatorName ?? "Operator"}</span>
              <span className="hx-operator-role">{authenticated ? "Workspace admin" : "Read-only access"}</span>
            </span>
            {authenticated ? (
              <button className="hx-signout" type="button" onClick={signOut} disabled={saving}>Sign out</button>
            ) : (
              <Link className="hx-signin" href="/login?next=%2Fsettings">Sign in</Link>
            )}
          </div>
        </div>
      </aside>
      <div className="hx-workspace">
      <header className="hx-topbar">
        <div className="hx-topbar-left">
          <div className="hx-breadcrumb"><span>Workspace</span><span aria-hidden="true">/</span><strong>Platform Settings</strong></div>
        </div>
        <div className="hx-topbar-actions">
          <span className="hx-engine-status"><span className="hx-status-dot" /> Configuration {config ? "Loaded" : "Unavailable"}</span>
          {authenticated ? (
            <button className="btn" type="button" onClick={signOut} disabled={saving}>Sign out</button>
          ) : (
            <Link href="/login?next=%2Fsettings" className="btn btn-primary">Admin sign in</Link>
          )}
        </div>
      </header>

      <div className="hx-main hx-settings-main hx-settings-content">
        <div className="flex flex-wrap items-end justify-between gap-4">
          <div className="max-w-2xl">
            <h1 className="text-3xl font-semibold tracking-tight text-[var(--text)] sm:text-4xl">
              Workspace settings
            </h1>
            <p className="mt-2 max-w-[65ch] text-sm leading-6 text-[var(--muted)]">
              Set the authorized scope, scanner behavior, and GUARDIAN response before a live assessment.
            </p>
          </div>
          {authenticated && (
            <button className="btn btn-primary" type="submit" form="settings-form" disabled={saving || !config}>
              {saving ? "Saving…" : "Save settings"}
            </button>
          )}
        </div>

        {error && (
          <div className="mt-6 rounded-2xl border border-[#fecdd3] bg-[#fff1f2] p-4 text-sm text-[#9f1239]" role="alert">
            <p>{error}</p>
            {!config && (
              <button className="btn mt-3" type="button" onClick={() => void loadSettings()}>
                Try loading again
              </button>
            )}
          </div>
        )}
        {notice && (
          <p className="mt-5 rounded-2xl border border-[#a7f3d0] bg-[#ecfdf5] px-4 py-3 text-sm text-[#065f46]" role="status">
            {notice}
          </p>
        )}

        {authenticated && session && (
          <section className="panel mt-6 p-5 sm:p-6" aria-labelledby="admin-audit-heading">
            <div className="flex flex-wrap items-start justify-between gap-4">
              <div>
                <h2 id="admin-audit-heading" className="text-lg font-semibold tracking-tight text-[var(--text)]">
                  Administrator session
                </h2>
                <p className="mt-1 text-sm leading-6 text-[var(--muted)]">
                  Persisted local session details and recent sign-in audit history.
                </p>
              </div>
              <span className="rounded-full border border-[#a7f3d0] bg-[#ecfdf5] px-3 py-1.5 text-xs font-medium text-[#065f46]">
                Active
              </span>
            </div>
            <dl className="mt-5 grid gap-4 border-y border-[var(--line)] py-4 text-sm sm:grid-cols-3">
              <div>
                <dt className="text-xs text-[var(--muted)]">Operator</dt>
                <dd className="mt-1 font-medium text-[var(--text)]">{session.operatorName}</dd>
              </div>
              <div>
                <dt className="text-xs text-[var(--muted)]">Signed in</dt>
                <dd className="mt-1 font-medium text-[var(--text)]">
                  <time dateTime={new Date(session.signedInAt).toISOString()}>
                    {new Date(session.signedInAt).toLocaleString()}
                  </time>
                </dd>
              </div>
              <div>
                <dt className="text-xs text-[var(--muted)]">Expires</dt>
                <dd className="mt-1 font-medium text-[var(--text)]">
                  <time dateTime={new Date(session.expiresAt).toISOString()}>
                    {new Date(session.expiresAt).toLocaleString()}
                  </time>
                </dd>
              </div>
            </dl>
            <div className="mt-5">
              <h3 className="text-sm font-semibold text-[var(--text)]">Recent sign-ins</h3>
              {loginHistory.length === 0 ? (
                <p className="mt-2 text-sm text-[var(--muted)]">No sign-in history is available.</p>
              ) : (
                <ul className="mt-3 divide-y divide-[var(--line)]">
                  {loginHistory.map((entry) => (
                    <li
                      key={entry.sessionId}
                      className="flex flex-wrap items-center justify-between gap-2 py-3 text-sm"
                    >
                      <span className="font-medium text-[var(--text)]">{entry.operatorName}</span>
                      <span className="text-xs text-[var(--muted)]">
                        <time dateTime={new Date(entry.signedInAt).toISOString()}>
                          {new Date(entry.signedInAt).toLocaleString()}
                        </time>
                        <span className="mx-1.5" aria-hidden="true">·</span>
                        {entry.rememberMe ? "7-day session" : "8-hour session"}
                      </span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </section>
        )}

        {!authenticated && config && (
          <section className="panel mt-6 grid gap-5 p-5 sm:grid-cols-[1fr_auto] sm:items-center sm:p-6" aria-labelledby="admin-access-heading">
            <div>
              <h2 id="admin-access-heading" className="text-sm font-semibold text-[var(--text)]">
                Administrator access required
              </h2>
              <p className="mt-1 max-w-[65ch] text-sm leading-6 text-[var(--muted)]">
                Settings are visible, but changes and local data actions require the existing secure admin session.
              </p>
            </div>
            <Link href="/login?next=%2Fsettings" className="btn btn-primary">
              Admin sign in
            </Link>
          </section>
        )}

        {config && (
          <form id="settings-form" onSubmit={saveSettings} className="mt-7">
            <div
              className={`grid items-start lg:grid-cols-2 ${
                config.appearance.gridDensity === "compact" ? "gap-3" : "gap-5"
              }`}
              data-density={config.appearance.gridDensity}
            >
              <SettingsCard
                id="general"
                title="General Workspace"
                description="Name this local HUNTERX workspace for operators and reports."
              >
                <label className="block text-xs font-medium text-[var(--text)]" htmlFor="workspace-name">
                  Workspace name
                  <input
                    id="workspace-name"
                    className={FIELD_CLASS}
                    maxLength={80}
                    value={config.workspace.name}
                    disabled={disabled}
                    onChange={(event) =>
                      setConfig({ ...config, workspace: { name: event.currentTarget.value } })
                    }
                  />
                </label>
              </SettingsCard>

              <SettingsCard
                id="appearance"
                title="Appearance & Grid Density"
                description="Warm Oslo Editorial Mesh stays in place; density changes the spacing of settings panels."
              >
                <div className="flex flex-wrap items-center justify-between gap-4">
                  <div>
                    <p className="text-xs font-medium text-[var(--text)]">Active palette</p>
                    <div className="mt-2 flex gap-2" aria-label="Warm Oslo palette">
                      {["#faf8f4", "#fffdf9", "#e6e3dc", "#18181b", "#f0a020", "#047857", "#be123c"].map((color) => (
                        <span
                          key={color}
                          className="h-6 w-6 rounded-full border border-black/10"
                          style={{ backgroundColor: color }}
                          title={color}
                        />
                      ))}
                    </div>
                  </div>
                  <label className="min-w-40 text-xs font-medium text-[var(--text)]" htmlFor="grid-density">
                    Panel spacing
                    <select
                      id="grid-density"
                      className={FIELD_CLASS}
                      value={config.appearance.gridDensity}
                      disabled={disabled}
                      onChange={(event) =>
                        setConfig({
                          ...config,
                          appearance: {
                            gridDensity: event.currentTarget.value as V2Config["appearance"]["gridDensity"],
                          },
                        })
                      }
                    >
                      <option value="comfortable">Comfortable</option>
                      <option value="compact">Compact</option>
                    </select>
                  </label>
                </div>
              </SettingsCard>

              <SettingsCard
                id="passport"
                title="Permission Passport"
                description="Keep active probing limited to the authorized local target and the selected built-in routes."
                className="lg:col-span-2"
              >
                <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
                  <label className="block text-xs font-medium text-[var(--text)]" htmlFor="authorized-domain">
                    Authorized domain
                    <input
                      id="authorized-domain"
                      className={FIELD_CLASS}
                      value={config.passport.authorizedDomain}
                      disabled={disabled}
                      autoComplete="url"
                      onChange={(event) =>
                        setConfig({
                          ...config,
                          passport: { ...config.passport, authorizedDomain: event.currentTarget.value },
                        })
                      }
                    />
                  </label>
                  <label className="block text-xs font-medium text-[var(--text)]" htmlFor="owner-handle">
                    Owner handle
                    <input
                      id="owner-handle"
                      className={FIELD_CLASS}
                      maxLength={80}
                      value={config.passport.ownerHandle}
                      disabled={disabled}
                      onChange={(event) =>
                        setConfig({
                          ...config,
                          passport: { ...config.passport, ownerHandle: event.currentTarget.value },
                        })
                      }
                    />
                  </label>
                  <label className="block text-xs font-medium text-[var(--text)]" htmlFor="consent-token">
                    Consent token ID
                    <input
                      id="consent-token"
                      className={FIELD_CLASS}
                      maxLength={160}
                      value={config.passport.consentTokenId}
                      disabled={disabled}
                      onChange={(event) =>
                        setConfig({
                          ...config,
                          passport: { ...config.passport, consentTokenId: event.currentTarget.value },
                        })
                      }
                    />
                  </label>
                  <label className="block text-xs font-medium text-[var(--text)]" htmlFor="scan-mode">
                    Scan mode
                    <select
                      id="scan-mode"
                      className={FIELD_CLASS}
                      value={config.passport.scanMode}
                      disabled={disabled}
                      onChange={(event) =>
                        setConfig({
                          ...config,
                          passport: {
                            ...config.passport,
                            scanMode: event.currentTarget.value as V2Config["passport"]["scanMode"],
                          },
                        })
                      }
                    >
                      <option value="zap_hybrid">ZAP hybrid</option>
                      <option value="authorized_active">Authorized active</option>
                      <option value="passive">Passive</option>
                    </select>
                  </label>
                  <label className="block text-xs font-medium text-[var(--text)]" htmlFor="rate-limit">
                    Rate limit (requests per minute)
                    <input
                      id="rate-limit"
                      className={FIELD_CLASS}
                      type="number"
                      min={1}
                      max={600}
                      step={1}
                      value={config.passport.rateLimitRpm}
                      disabled={disabled}
                      onChange={(event) =>
                        setConfig({
                          ...config,
                          passport: { ...config.passport, rateLimitRpm: Number(event.currentTarget.value) },
                        })
                      }
                    />
                  </label>
                  <ToggleField
                    id="passport-active"
                    label="Permission active"
                    description="Activates this recorded scope for authorized assessment workflows."
                    checked={config.passport.active}
                    disabled={disabled}
                    onChange={(active) =>
                      setConfig({ ...config, passport: { ...config.passport, active } })
                    }
                  />
                </div>
                <fieldset className="mt-5">
                  <legend className="text-xs font-medium text-[var(--text)]">Allowed route paths</legend>
                  <div className="mt-2 grid gap-2 sm:grid-cols-2">
                    {ROUTES.map((route) => (
                      <label
                        key={route}
                        className="flex items-center gap-3 rounded-xl border border-[var(--line)] bg-[#faf8f4] px-4 py-3 text-sm text-[var(--text)]"
                      >
                        <input
                          type="checkbox"
                          className="h-4 w-4 accent-[#047857] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#f0a020]"
                          checked={config.passport.allowedRoutePaths.includes(route)}
                          disabled={disabled}
                          onChange={(event) => {
                            const allowedRoutePaths = event.currentTarget.checked
                              ? [...config.passport.allowedRoutePaths, route]
                              : config.passport.allowedRoutePaths.filter((item) => item !== route);
                            setConfig({
                              ...config,
                              passport: { ...config.passport, allowedRoutePaths },
                            });
                          }}
                        />
                        <code className="mono text-xs">{route}</code>
                      </label>
                    ))}
                  </div>
                </fieldset>
              </SettingsCard>

              <SettingsCard
                id="scanner"
                title="Scan & OWASP ZAP Engine"
                description="Configure the optional local ZAP daemon and the built-in probe confidence behavior."
              >
                <label className="block text-xs font-medium text-[var(--text)]" htmlFor="zap-url">
                  OWASP ZAP daemon URL
                  <input
                    id="zap-url"
                    className={FIELD_CLASS}
                    type="url"
                    placeholder="http://localhost:8080"
                    value={config.scanner.zapDaemonUrl}
                    disabled={disabled}
                    onChange={(event) =>
                      setConfig({
                        ...config,
                        scanner: { ...config.scanner, zapDaemonUrl: event.currentTarget.value },
                      })
                    }
                  />
                </label>
                <div className="mt-5 rounded-xl border border-[#e6e3dc] bg-[#faf8f4] p-4">
                  <div className="flex items-center justify-between gap-3 text-sm">
                    <span className="font-medium text-[var(--text)]">Built-in probe fallback</span>
                    <span className="rounded-full bg-[#ecfdf5] px-2.5 py-1 text-xs font-semibold text-[#065f46]">
                      Always enabled
                    </span>
                  </div>
                  <p className="mt-1 text-xs leading-5 text-[var(--muted)]">
                    The local probe engine remains available if no ZAP daemon URL is configured.
                  </p>
                </div>
                <label className="mt-5 block text-xs font-medium text-[var(--text)]" htmlFor="confidence">
                  Minimum confidence threshold
                  <span className="mono float-right text-[var(--muted)]">
                    {config.scanner.minimumConfidenceThreshold}%
                  </span>
                  <input
                    id="confidence"
                    className="mt-3 w-full accent-[#f0a020] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#047857]"
                    type="range"
                    min={0}
                    max={100}
                    step={1}
                    value={config.scanner.minimumConfidenceThreshold}
                    disabled={disabled}
                    onChange={(event) =>
                      setConfig({
                        ...config,
                        scanner: {
                          ...config.scanner,
                          minimumConfidenceThreshold: Number(event.currentTarget.value),
                        },
                      })
                    }
                  />
                </label>
                <div className="mt-5">
                  <ToggleField
                    id="auto-retest"
                    label="Auto-retest after patching"
                    description="Keep the retest preference with this scanner profile."
                    checked={config.scanner.autoRetestAfterPatching}
                    disabled={disabled}
                    onChange={(autoRetestAfterPatching) =>
                      setConfig({
                        ...config,
                        scanner: { ...config.scanner, autoRetestAfterPatching },
                      })
                    }
                  />
                </div>
              </SettingsCard>

              <SettingsCard
                id="guardian"
                title="GUARDIAN Mode & 1-Click Rollback"
                description="Choose how matching requests are handled and keep a restorable snapshot of deployed rules."
              >
                <label className="block text-xs font-medium text-[var(--text)]" htmlFor="guardian-mode">
                  Enforcement mode
                  <select
                    id="guardian-mode"
                    className={FIELD_CLASS}
                    value={config.guardian.mode}
                    disabled={disabled}
                    onChange={(event) =>
                      setConfig({
                        ...config,
                        guardian: {
                          ...config.guardian,
                          mode: event.currentTarget.value as V2Config["guardian"]["mode"],
                        },
                      })
                    }
                  >
                    <option value="monitoring">Monitoring</option>
                    <option value="auto_block">Auto-block</option>
                    <option value="admin_approval">Admin approval</option>
                  </select>
                </label>
                <div className="mt-4">
                  <ToggleField
                    id="benign-dry-run"
                    label="Dry-run rules against benign traffic"
                    description="A rule that matches the built-in benign samples is rejected before deployment."
                    checked={config.guardian.benignTrafficDryRun}
                    disabled={disabled}
                    onChange={(benignTrafficDryRun) =>
                      setConfig({
                        ...config,
                        guardian: { ...config.guardian, benignTrafficDryRun },
                      })
                    }
                  />
                </div>
                <div className="mt-5 rounded-xl border border-[var(--line)] bg-[#faf8f4] p-4">
                  <p className="text-xs font-medium text-[var(--text)]">Latest rule snapshot</p>
                  {config.guardian.rollbackSnapshot ? (
                    <p className="mt-1 text-xs leading-5 text-[var(--muted)]">
                      {config.guardian.rollbackSnapshot.rules.length} rules captured{" "}
                      {new Date(config.guardian.rollbackSnapshot.capturedAt).toLocaleString()}.
                    </p>
                  ) : (
                    <p className="mt-1 text-xs leading-5 text-[var(--muted)]">
                      No snapshot yet. New rule deployments also capture the previous rule set automatically.
                    </p>
                  )}
                  <div className="mt-4 flex flex-wrap gap-2">
                    <button
                      className="btn"
                      type="button"
                      disabled={disabled}
                      onClick={() => void runAction("snapshot")}
                    >
                      Capture snapshot
                    </button>
                    <button
                      className="btn"
                      type="button"
                      disabled={disabled || !config.guardian.rollbackSnapshot}
                      onClick={() => void runAction("rollback")}
                    >
                      Roll back rules
                    </button>
                  </div>
                </div>
              </SettingsCard>

              <SettingsCard
                id="gemini"
                title="Gemini AI Intelligence"
                description="Control whether security explanations may use the configured Gemini provider."
              >
                <ToggleField
                  id="gemini-enabled"
                  label="Enable Gemini AI"
                  description="When disabled, HUNTERX uses its built-in plain-language explanations and makes no Gemini requests."
                  checked={config.ai.geminiEnabled}
                  disabled={disabled}
                  onChange={(geminiEnabled) => setConfig({ ...config, ai: { geminiEnabled } })}
                />
              </SettingsCard>

              <SettingsCard
                id="privacy"
                title="Local History & Privacy"
                description="Clear local activity without removing active protections, or reset the full dashboard state."
              >
                <div className="flex flex-wrap gap-2">
                  <button
                    className="btn"
                    type="button"
                    disabled={disabled}
                    onClick={() => void runAction("purge-history")}
                  >
                    Purge request & scan history
                  </button>
                  <button
                    className="btn btn-danger"
                    type="button"
                    disabled={disabled}
                    onClick={() => void runAction("reset-state")}
                  >
                    Reset HUNTERX state
                  </button>
                </div>
                <p className="mt-3 text-xs leading-5 text-[var(--muted)]">
                  Purging removes recorded requests and scans while retaining findings and active WAF rules.
                  Resetting also removes findings and active rules; permission and workspace settings remain.
                </p>
              </SettingsCard>
            </div>
            {authenticated && (
              <div className="mt-6 flex justify-end">
                <button className="btn btn-primary" type="submit" disabled={saving}>
                  {saving ? "Saving…" : "Save settings"}
                </button>
              </div>
            )}
          </form>
        )}
      </div>
      </div>
    </main>
  );
}
