"use client";

import { useRef } from "react";
import { gsap } from "gsap";
import { useGSAP } from "@gsap/react";

gsap.registerPlugin(useGSAP);

const INITIALIZATION_STEPS = [
  "Verifying Permission Passport & domain scope guardrails",
  "Mounting HUNTER live probe & evidence validation engine",
  "Synchronizing GUARDIAN real-time WAF policy rules",
  "Connecting Gemini AI security intelligence reasoning",
];

export default function BootScreen() {
  const root = useRef<HTMLDivElement>(null);

  useGSAP(
    () => {
      if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;
      gsap
        .timeline({ defaults: { ease: "power3.out" } })
        .from(".boot-brand", { y: 12, autoAlpha: 0, duration: 0.45 })
        .from(".boot-heading", { y: 10, autoAlpha: 0, duration: 0.4 }, "-=0.2")
        .from(
          ".boot-step",
          { x: -8, autoAlpha: 0, duration: 0.32, stagger: 0.09 },
          "-=0.16",
        );
    },
    { scope: root },
  );

  return (
    <main
      ref={root}
      className="grid min-h-screen place-items-center px-5 py-12"
      style={{
        backgroundColor: "#faf8f4",
        backgroundImage:
          "radial-gradient(circle at 50% 0%, rgba(240, 160, 32, 0.13), transparent 36%), linear-gradient(rgba(230, 227, 220, 0.22) 1px, transparent 1px), linear-gradient(90deg, rgba(230, 227, 220, 0.22) 1px, transparent 1px)",
        backgroundSize: "auto, 36px 36px, 36px 36px",
      }}
      role="status"
      aria-live="polite"
    >
      <section className="w-full max-w-xl rounded-3xl border border-[#e6e3dc] bg-[#fffdf9] p-7 shadow-[0_24px_70px_-42px_rgba(63,48,20,0.34)] sm:p-10">
        <div className="boot-brand flex items-center gap-3">
          <span className="grid h-11 w-11 place-items-center rounded-full bg-[#f0a020] text-lg font-bold text-[#18181b]">
            H
          </span>
          <div>
            <p className="text-sm font-semibold tracking-[0.08em] text-[#18181b]">HUNTERX</p>
            <p className="mt-0.5 text-xs text-[#52525b]">Security command center</p>
          </div>
        </div>

        <div className="boot-heading mt-10">
          <h1 className="text-2xl font-semibold tracking-tight text-[#18181b] sm:text-3xl">
            Preparing your security workspace
          </h1>
          <p className="mt-2 max-w-[65ch] text-sm leading-6 text-[#52525b]">
            Bringing the protected subsystems into view.
          </p>
        </div>

        <ul className="mt-7 space-y-3" aria-label="Subsystem initialization steps">
          {INITIALIZATION_STEPS.map((step) => (
            <li
              key={step}
              className="boot-step flex items-start gap-3 rounded-xl border border-[#e6e3dc] bg-[#faf8f4] px-4 py-3"
            >
              <span
                aria-hidden="true"
                className="mt-1.5 h-2 w-2 shrink-0 rounded-full bg-[#f0a020] shadow-[0_0_0_4px_rgba(240,160,32,0.14)]"
              />
              <span className="text-sm leading-5 text-[#27272a]">{step}</span>
            </li>
          ))}
        </ul>

        <div className="mt-7 flex items-center gap-2 border-t border-[#e6e3dc] pt-5 text-xs text-[#52525b]">
          <span className="h-2 w-2 rounded-full bg-[#047857]" aria-hidden="true" />
          <span>Loading interface</span>
        </div>
      </section>
    </main>
  );
}
