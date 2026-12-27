"use client";

import Link from "next/link";
import { useEffect, useState, type FormEvent } from "react";

type SessionResponse = {
  authenticated: boolean;
  error?: string;
};

function getNextPath(): string {
  const candidate = new URLSearchParams(window.location.search).get("next");
  if (!candidate) return "/";

  try {
    const destination = new URL(candidate, window.location.origin);
    return destination.origin === window.location.origin
      ? `${destination.pathname}${destination.search}${destination.hash}`
      : "/";
  } catch {
    return "/";
  }
}

export default function AdminLoginPage() {
  const [operatorName, setOperatorName] = useState("security-admin");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [rememberMe, setRememberMe] = useState(false);
  const [checkingSession, setCheckingSession] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    void fetch("/api/admin/session", { cache: "no-store" })
      .then(async (response) => {
        if (!response.ok) throw new Error("Could not verify the current admin session.");
        return (await response.json()) as SessionResponse;
      })
      .then(({ authenticated }) => {
        if (active && authenticated) window.location.replace(getNextPath());
      })
      .catch(() => {
        if (active) setError("Could not verify the current session. You can still sign in below.");
      })
      .finally(() => {
        if (active) setCheckingSession(false);
      });
    return () => {
      active = false;
    };
  }, []);

  async function signIn(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSubmitting(true);
    setError(null);
    try {
      const response = await fetch("/api/admin/session", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ operatorName, password, rememberMe }),
      });
      const result = (await response.json()) as SessionResponse;
      if (!response.ok || !result.authenticated) {
        throw new Error(result.error ?? "Admin sign-in failed. Check your password and try again.");
      }
      window.location.assign(getNextPath());
    } catch (signInError) {
      setError(
        signInError instanceof Error
          ? signInError.message
          : "Could not complete admin sign-in. Please try again.",
      );
    } finally {
      setSubmitting(false);
    }
  }

  const showDevelopmentHint = process.env.NODE_ENV !== "production";

  return (
    <main className="hx-auth-layout">
      <section className="hx-auth-branding">
        <Link
          href="/"
          className="hx-auth-brand focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-[#f0a020]"
        >
          <svg className="h-9 w-9" viewBox="0 0 36 36" fill="none" aria-hidden="true">
            <rect x="1" y="1" width="34" height="34" rx="10" fill="#18181b" />
            <path d="M18 6.5 28 10v7.4c0 6.1-3.9 10.5-10 13.3-6.1-2.8-10-7.2-10-13.3V10l10-3.5Z" stroke="#f0a020" strokeWidth="1.5" />
            <circle cx="18" cy="17.5" r="5.2" stroke="#fffdf9" strokeWidth="1.3" />
            <path d="M18 12.3v10.4M12.8 17.5h10.4M18 17.5l5-5" stroke="#fffdf9" strokeWidth="1.1" strokeLinecap="round" />
            <circle cx="23" cy="12.5" r="1.5" fill="#f0a020" />
          </svg>
          <span>
            <strong>HUNTERX</strong>
            <small>Security Command Center</small>
          </span>
        </Link>

        <div className="hx-auth-message">
          <h1>Secure the path from finding to fix.</h1>
          <p>
            Review authorized scans, deploy virtual patches, and inspect GUARDIAN traffic from a single local security workspace.
          </p>
          <div className="hx-auth-capabilities">
            <span><svg viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="m4 10 4 4 8-8" /></svg>Permission-bound target scanning</span>
            <span><svg viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="m4 10 4 4 8-8" /></svg>GUARDIAN WAF enforcement</span>
            <span><svg viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="m4 10 4 4 8-8" /></svg>Local operator session controls</span>
          </div>
        </div>
        <p className="hx-auth-footnote">Admin credentials are exchanged for an HttpOnly session cookie and never stored in browser storage.</p>
      </section>

      <div className="hx-auth-form-wrap">
      <div className="hx-auth-form">
        <section className="panel p-6 sm:p-8" aria-labelledby="admin-login-title">
          <div className="flex items-start gap-4">
            <span className="grid h-11 w-11 shrink-0 place-items-center rounded-2xl border border-[#f1d8a8] bg-[#fff4df] text-[#7c4a06]">
              <svg
                viewBox="0 0 24 24"
                className="h-5 w-5"
                fill="none"
                stroke="currentColor"
                strokeWidth="1.7"
                strokeLinecap="round"
                strokeLinejoin="round"
                aria-hidden="true"
              >
                <rect x="4" y="10" width="16" height="11" rx="2" />
                <path d="M8 10V7a4 4 0 0 1 8 0v3M12 14v3" />
              </svg>
            </span>
            <div className="pt-0.5">
              <h1
                id="admin-login-title"
                className="text-2xl font-semibold tracking-tight text-[var(--text)]"
              >
                Administrator sign in
              </h1>
              <p className="mt-2 text-sm leading-6 text-[var(--muted)]">
                Authenticate an operator to manage GUARDIAN and workspace controls.
              </p>
            </div>
          </div>

          {error && (
            <p
              className="hx-auth-alert mt-5"
              role="alert"
            >
              {error}
            </p>
          )}

          {checkingSession ? (
            <p className="mt-7 text-sm text-[var(--muted)]" role="status">
              Checking your existing session…
            </p>
          ) : (
            <form onSubmit={signIn}             className="mt-7 space-y-5">
              <label
                htmlFor="operator-name"
                className="block text-sm font-medium text-[var(--text)]"
              >
                Operator name or email
                <input
                  id="operator-name"
                  name="operatorName"
                  type="text"
                  autoComplete="username"
                  maxLength={80}
                  required
                  value={operatorName}
                  onChange={(event) => setOperatorName(event.currentTarget.value)}
                  disabled={submitting}
                  className="mt-2 w-full rounded-xl border border-[var(--line)] bg-[#fffdf9] px-3.5 py-3 text-sm text-[var(--text)] outline-none transition focus:border-[#f0a020] focus:ring-2 focus:ring-[#f0a020]/20 disabled:cursor-not-allowed disabled:opacity-55"
                />
              </label>

              <div>
                <label
                  htmlFor="admin-password"
                  className="block text-sm font-medium text-[var(--text)]"
                >
                  Admin password
                </label>
                <span className="relative mt-2 block">
                  <input
                    id="admin-password"
                    name="password"
                    type={showPassword ? "text" : "password"}
                    autoComplete="current-password"
                    required
                    value={password}
                    onChange={(event) => setPassword(event.currentTarget.value)}
                    disabled={submitting}
                    className="w-full rounded-xl border border-[var(--line)] bg-[#fffdf9] px-3.5 py-3 pr-20 text-sm text-[var(--text)] outline-none transition focus:border-[#f0a020] focus:ring-2 focus:ring-[#f0a020]/20 disabled:cursor-not-allowed disabled:opacity-55"
                  />
                  <button
                    type="button"
                    className="absolute inset-y-0 right-3 my-auto h-8 rounded-md px-1 text-xs font-medium text-[var(--muted)] underline decoration-[var(--line)] underline-offset-4 hover:text-[var(--text)] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#f0a020]"
                    onClick={() => setShowPassword((visible) => !visible)}
                    aria-label={showPassword ? "Hide admin password" : "Show admin password"}
                    aria-pressed={showPassword}
                  >
                    {showPassword ? "Hide" : "Show"}
                  </button>
                </span>
              </div>

              <label className="flex cursor-pointer items-start gap-3 text-sm text-[var(--text)]">
                <input
                  type="checkbox"
                  checked={rememberMe}
                  onChange={(event) => setRememberMe(event.currentTarget.checked)}
                  disabled={submitting}
                  className="mt-0.5 h-4 w-4 shrink-0 accent-[#f0a020] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#f0a020]"
                />
                <span>
                  Keep me signed in (7 days)
                  <span className="mt-1 block text-xs leading-5 text-[var(--muted)]">
                    Otherwise, this browser session expires after 8 hours.
                  </span>
                </span>
              </label>

              <button
                type="submit"
                disabled={submitting || checkingSession}
                className="btn btn-primary hx-auth-submit"
              >
                {submitting ? "Signing in…" : "Sign in to HUNTERX"}
                {!submitting && (
                  <svg
                    viewBox="0 0 20 20"
                    className="h-4 w-4"
                    fill="none"
                    stroke="currentColor"
                    strokeWidth="1.8"
                    strokeLinecap="round"
                    strokeLinejoin="round"
                    aria-hidden="true"
                  >
                    <path d="M4 10h12M11 5l5 5-5 5" />
                  </svg>
                )}
              </button>
            </form>
          )}

          {showDevelopmentHint && (
            <p className="hx-auth-hint mt-5">
              Local demo: if <code className="mono">HUNTERX_ADMIN_PASSWORD</code> is unset,
              the default password is <code className="mono font-semibold">hunterx-admin</code>.
              For a custom value, check your local environment.
            </p>
          )}

          <div className="mt-6 border-t border-[var(--line)] pt-4">
            <Link
              href="/"
              className="text-sm font-medium text-[var(--muted)] underline decoration-[var(--line)] underline-offset-4 transition hover:text-[var(--text)] focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-[#f0a020]"
            >
              Return to Command Center
            </Link>
          </div>
        </section>

      </div>
      </div>
    </main>
  );
}
