"use client";

import { useEffect, useRef, useState, type FormEvent } from "react";
import Image from "next/image";
import Link from "next/link";
import { useRouter } from "next/navigation";
import EarthBackdrop from "@/components/EarthBackdrop";

type AuthView = "sign-in" | "sign-up" | "forgot-password" | "verify-email" | "reset-password";
type Notice = { tone: "error" | "success" | "info"; text: string } | null;

async function readResponse(response: Response): Promise<Record<string, unknown>> {
  const value: unknown = await response.json().catch(() => null);
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("The server returned an invalid response.");
  }
  if (!response.ok) {
    const message = "error" in value && typeof value.error === "string"
      ? value.error
      : `Request failed (${response.status}).`;
    throw new Error(message);
  }
  return value as Record<string, unknown>;
}

export function Brand() {
  return (
    <Link href="/" className="entry-brand" aria-label="HUNTERX home">
      <span className="entry-brand-mark" aria-hidden="true">HX</span>
      <span>HUNTERX</span>
    </Link>
  );
}

export function PlanetPanel({ compact = false }: { compact?: boolean }) {
  return (
    <aside className={`entry-planet${compact ? " entry-planet-compact" : ""}`} aria-label="Illustration of Earth viewed from space">
      <EarthBackdrop />
      <div className="entry-planet-shade" />
      <div className="entry-planet-topline">
        <span className="entry-live-mark" />
        <span>HUNTERX SECURITY OPERATIONS</span>
      </div>
      <div className="entry-planet-copy">
        <Image src="/images/hunter-radar.svg" alt="" width={58} height={44} priority className="entry-radar-mark" />
        <p className="entry-eyebrow">A clearer view of your security posture</p>
        <h2>Stay close<br />to your surface.</h2>
        <p className="entry-planet-description">
          One private workspace for your findings, virtual protections, and review history.
        </p>
      </div>
      <div className="entry-planet-coordinate" aria-hidden="true">EARTH · 01 / SECURE WORKSPACE</div>
    </aside>
  );
}

function PasswordField({
  id,
  label,
  value,
  onChange,
  autoComplete,
}: {
  id: string;
  label: string;
  value: string;
  onChange: (value: string) => void;
  autoComplete: string;
}) {
  const [visible, setVisible] = useState(false);
  return (
    <div className="auth-field">
      <label htmlFor={id}>{label}</label>
      <div className="auth-password-wrap">
        <input
          id={id}
          name={id}
          type={visible ? "text" : "password"}
          autoComplete={autoComplete}
          required
          minLength={12}
          maxLength={128}
          value={value}
          onChange={(event) => onChange(event.target.value)}
        />
        <button
          className="auth-visibility"
          type="button"
          onClick={() => setVisible((current) => !current)}
          aria-label={visible ? `Hide ${label.toLowerCase()}` : `Show ${label.toLowerCase()}`}
          aria-pressed={visible}
        >
          {visible ? "Hide" : "Show"}
        </button>
      </div>
    </div>
  );
}

export default function AuthExperience({ view }: { view: AuthView }) {
  const router = useRouter();
  const [displayName, setDisplayName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [passwordConfirmation, setPasswordConfirmation] = useState("");
  const [token, setToken] = useState("");
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<Notice>(null);
  const verificationStarted = useRef(false);

  useEffect(() => {
    const query = new URLSearchParams(window.location.search);
    setToken(query.get("token") ?? "");
    if (view === "verify-email") {
      if (verificationStarted.current) return;
      verificationStarted.current = true;
      const verificationToken = query.get("token");
      if (!verificationToken) {
        setNotice({ tone: "error", text: "This verification link is incomplete or invalid." });
        return;
      }
      setBusy(true);
      fetch("/api/auth/verify-email", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ token: verificationToken }),
      })
        .then(readResponse)
        .then(() => setNotice({ tone: "success", text: "Email verified. Your account is ready to sign in." }))
        .catch((error: unknown) => setNotice({
          tone: "error",
          text: error instanceof Error ? error.message : "Email verification failed.",
        }))
        .finally(() => setBusy(false));
    }
  }, [view]);

  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setNotice(null);

    if ((view === "sign-up" || view === "reset-password") && password.length < 12) {
      setNotice({ tone: "error", text: "Use a password with at least 12 characters." });
      return;
    }
    if ((view === "sign-up" || view === "reset-password") && password !== passwordConfirmation) {
      setNotice({ tone: "error", text: "The passwords do not match." });
      return;
    }
    if ((view === "sign-up" || view === "forgot-password") &&
      !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())) {
      setNotice({ tone: "error", text: "Enter a valid email address." });
      return;
    }
    if (view === "sign-in" && !email.trim()) {
      setNotice({ tone: "error", text: "Enter your email address or admin username." });
      return;
    }
    if (view === "reset-password" && !token) {
      setNotice({ tone: "error", text: "Open the reset link from your email to choose a new password." });
      return;
    }

    const endpoints: Record<Exclude<AuthView, "verify-email">, string> = {
      "sign-in": "/api/auth/login",
      "sign-up": "/api/auth/signup",
      "forgot-password": "/api/auth/forgot-password",
      "reset-password": "/api/auth/reset-password",
    };
    const body = view === "sign-in"
      ? { email: email.trim(), password }
      : view === "sign-up"
        ? { email: email.trim(), displayName: displayName.trim(), password, passwordConfirmation }
        : view === "forgot-password"
          ? { email: email.trim() }
          : { token, password, passwordConfirmation };

    setBusy(true);
    try {
      const response = await fetch(endpoints[view as Exclude<AuthView, "verify-email">], {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
      });
      const result = await readResponse(response);
      if (view === "sign-in") {
        router.replace("/dashboard");
        return;
      }
      if (view === "sign-up") {
        setNotice({ tone: "success", text: String(result.message ?? "Check your email to verify your account.") });
        setPassword("");
        setPasswordConfirmation("");
      } else if (view === "forgot-password") {
        setNotice({ tone: "success", text: String(result.message ?? "If an account exists, a reset link will arrive shortly.") });
      } else {
        setNotice({ tone: "success", text: String(result.message ?? "Password reset. Sign in with your new password.") });
        setPassword("");
        setPasswordConfirmation("");
      }
    } catch (error) {
      setNotice({ tone: "error", text: error instanceof Error ? error.message : "The request failed. Try again." });
    } finally {
      setBusy(false);
    }
  };

  const headings: Record<AuthView, { eyebrow: string; title: string; description: string }> = {
    "sign-in": { eyebrow: "WELCOME BACK", title: "Sign in to your workspace", description: "Continue to your private security dashboard." },
    "sign-up": { eyebrow: "YOUR WORKSPACE", title: "Create your account", description: "Start with a private workspace for your security reviews." },
    "forgot-password": { eyebrow: "ACCOUNT RECOVERY", title: "Reset your password", description: "We’ll send a one-time reset link to your verified email." },
    "verify-email": { eyebrow: "EMAIL VERIFICATION", title: "Confirm your address", description: "Verify your email to finish setting up your HUNTERX account." },
    "reset-password": { eyebrow: "ACCOUNT RECOVERY", title: "Choose a new password", description: "Use at least 12 characters. Reset links expire after 30 minutes." },
  };
  const heading = headings[view];

  return (
    <main className="entry-layout auth-layout">
      <section className="auth-pane" aria-labelledby="auth-heading">
        <div className="auth-pane-inner">
          <Brand />
          <div className="auth-heading-block">
            <span className="auth-eyebrow">{heading.eyebrow}</span>
            <h1 id="auth-heading">{heading.title}</h1>
            <p>{heading.description}</p>
          </div>

          {view === "verify-email" ? (
            <div className="auth-result" aria-live="polite">
              {busy ? <span className="auth-spinner" aria-label="Verifying email" /> : null}
              {notice && <p className={`auth-notice auth-notice-${notice.tone}`} role={notice.tone === "error" ? "alert" : "status"}>{notice.text}</p>}
              <Link className="auth-primary-link" href="/sign-in">Continue to sign in</Link>
            </div>
          ) : (
            <form className="auth-form" onSubmit={submit} noValidate>
              {view === "sign-up" && (
                <div className="auth-field">
                  <label htmlFor="display-name">Your name</label>
                  <input id="display-name" name="name" autoComplete="name" maxLength={80} required value={displayName} onChange={(event) => setDisplayName(event.target.value)} />
                </div>
              )}

              {(view === "sign-in" || view === "sign-up" || view === "forgot-password") && (
                <div className="auth-field">
                  <label htmlFor="email-address">{view === "sign-in" ? "Email or admin username" : "Email address"}</label>
                  <input id="email-address" name="email" type={view === "sign-in" ? "text" : "email"} autoComplete={view === "sign-in" ? "username" : "email"} maxLength={254} required value={email} onChange={(event) => setEmail(event.target.value)} />
                </div>
              )}

              {view === "sign-in" && (
                <div className="auth-password-heading">
                  <span>Password</span>
                  <Link href="/forgot-password">Forgot password?</Link>
                </div>
              )}
              {(view === "sign-in" || view === "sign-up" || view === "reset-password") && (
                <PasswordField
                  id="account-password"
                  label={view === "reset-password" ? "New password" : "Password"}
                  value={password}
                  onChange={setPassword}
                  autoComplete={view === "sign-in" ? "current-password" : "new-password"}
                />
              )}
              {(view === "sign-up" || view === "reset-password") && (
                <PasswordField
                  id="password-confirmation"
                  label="Confirm password"
                  value={passwordConfirmation}
                  onChange={setPasswordConfirmation}
                  autoComplete="new-password"
                />
              )}

              {notice && <p className={`auth-notice auth-notice-${notice.tone}`} role={notice.tone === "error" ? "alert" : "status"}>{notice.text}</p>}
              <button className="auth-submit" type="submit" disabled={busy}>
                {busy ? <><span className="auth-spinner" /> Processing…</> :
                  view === "sign-in" ? "Sign in" :
                    view === "sign-up" ? "Create account" :
                      view === "forgot-password" ? "Send reset link" : "Save new password"}
              </button>
            </form>
          )}

          <div className="auth-switcher">
            {view === "sign-in" && <p>New to HUNTERX? <Link href="/sign-up">Create an account</Link></p>}
            {view === "sign-up" && <p>Already have an account? <Link href="/sign-in">Sign in</Link></p>}
            {view === "forgot-password" && <p>Remember your password? <Link href="/sign-in">Return to sign in</Link></p>}
            {view === "reset-password" && <p>Need another link? <Link href="/forgot-password">Request a new reset link</Link></p>}
            {view === "verify-email" && <p>Already verified? <Link href="/sign-in">Sign in to HUNTERX</Link></p>}
          </div>
          <p className="auth-footnote">Protected by a private, owner-managed workspace.</p>
        </div>
      </section>
      <PlanetPanel />
    </main>
  );
}