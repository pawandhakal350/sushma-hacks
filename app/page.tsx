import { cookies } from "next/headers";
import Link from "next/link";
import { redirect } from "next/navigation";
import { Brand, PlanetPanel } from "@/components/AuthExperience";
import { getAuthenticatedUserFromToken, SESSION_COOKIE } from "@/lib/auth";

export default async function Home() {
  const cookieStore = await cookies();
  if (getAuthenticatedUserFromToken(cookieStore.get(SESSION_COOKIE)?.value ?? null)) redirect("/dashboard");

  return (
    <main className="entry-layout landing-layout">
      <section className="landing-pane">
        <div className="landing-pane-inner">
          <Brand />
          <div className="landing-copy">
            <span className="auth-eyebrow">HUNTERX SECURITY OPERATIONS</span>
            <h1>See your security surface clearly.</h1>
            <p>Bring your review history, local control checks, and virtual protections into one private workspace.</p>
            <div className="landing-actions">
              <Link className="auth-submit" href="/sign-in">Sign in <span aria-hidden="true">↗</span></Link>
              <Link className="landing-secondary" href="/sign-up">Create an account</Link>
            </div>
          </div>
          <div className="landing-foot">
            <span className="landing-foot-mark" />
            <span>Private workspace · owner-managed access</span>
          </div>
        </div>
      </section>
      <PlanetPanel />
    </main>
  );
}
