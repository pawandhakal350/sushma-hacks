"use client";

import { useRef, useState, type CSSProperties } from "react";
import { gsap } from "gsap";
import { ScrollTrigger } from "gsap/ScrollTrigger";
import { useGSAP } from "@gsap/react";
import type { AttackEvent, Finding, State } from "@/lib/store";

gsap.registerPlugin(ScrollTrigger, useGSAP);

type StoryView = "world" | "paths";

type StoryNode = {
  id: string;
  label: string;
  kind: string;
  route: string;
  x: number;
  y: number;
  description: string;
  endpoint?: string;
};

const STORY_NODES: StoryNode[] = [
  {
    id: "visitor",
    label: "A visitor",
    kind: "Entry",
    route: "browser",
    x: 8,
    y: 48,
    description: "A person opens the HUNTERX application in a browser.",
  },
  {
    id: "console",
    label: "HUNTERX",
    kind: "Application",
    route: "/",
    x: 25,
    y: 48,
    description: "The existing command center. Its controls call the app's built-in handlers.",
  },
  {
    id: "state",
    label: "State",
    kind: "API",
    route: "GET /api/state",
    x: 47,
    y: 13,
    endpoint: "/api/state",
    description: "The browser reads scan findings, Guardian rules, approvals, and request events here.",
  },
  {
    id: "hunter",
    label: "HUNTER scan",
    kind: "Action",
    route: "POST /api/state · scan",
    x: 47,
    y: 36,
    endpoint: "/api/state",
    description: "The existing scan records seeded local control-test scenarios and asks the AI helper for an explanation.",
  },
  {
    id: "simulator",
    label: "Attack simulator",
    kind: "Demo action",
    route: "Local test requests",
    x: 47,
    y: 68,
    description: "The simulator sends test payloads only to HUNTERX's built-in login and search targets.",
  },
  {
    id: "headers",
    label: "Header check",
    kind: "Read-only check",
    route: "POST /api/hunter/headers",
    x: 25,
    y: 86,
    endpoint: "/api/hunter/headers",
    description: "After the authorization confirmation, this route checks headers on the submitted public domain.",
  },
  {
    id: "guardian",
    label: "GUARDIAN",
    kind: "In-process filter",
    route: "Rules + approval mode",
    x: 68,
    y: 68,
    description: "The current process evaluates demo requests against the locally stored rules and approval mode.",
  },
  {
    id: "login",
    label: "Login target",
    kind: "Demo endpoint",
    route: "POST /api/target/login",
    x: 87,
    y: 48,
    endpoint: "/api/target/login",
    description: "A built-in demonstration handler. It is not an external customer website.",
  },
  {
    id: "search",
    label: "Search target",
    kind: "Demo endpoint",
    route: "GET /api/target/search",
    x: 87,
    y: 83,
    endpoint: "/api/target/search",
    description: "A built-in demonstration handler. It is not an external customer website.",
  },
  {
    id: "ai",
    label: "AI explanation",
    kind: "Server helper",
    route: "Gemini or static fallback",
    x: 68,
    y: 18,
    description: "Scan explanations use Gemini when configured; otherwise the existing static fallback is shown.",
  },
];

const STORY_EDGES = [
  { from: "visitor", to: "console", curve: 0 },
  { from: "console", to: "state", curve: -48 },
  { from: "console", to: "hunter", curve: -13 },
  { from: "hunter", to: "state", curve: 11 },
  { from: "hunter", to: "ai", curve: -8 },
  { from: "console", to: "simulator", curve: 19 },
  { from: "simulator", to: "guardian", curve: 0 },
  { from: "guardian", to: "login", curve: -12 },
  { from: "guardian", to: "search", curve: 14 },
  { from: "console", to: "headers", curve: 20 },
];

function eventsForEndpoint(events: AttackEvent[], endpoint?: string) {
  return endpoint ? events.filter((event) => event.endpoint === endpoint) : [];
}

function findingsForEndpoint(findings: Finding[], endpoint?: string) {
  return endpoint ? findings.filter((finding) => finding.endpoint === endpoint) : [];
}

function findingsForNode(findings: Finding[], node: StoryNode) {
  return findingsForEndpoint(findings, node.endpoint);
}

function statusForNode(state: State, node: StoryNode) {
  if (node.id === "ai") {
    if (!state.insight) return "not run";
    return state.insight.source === "gemini" ? "Gemini connected" : "static explanation";
  }
  if (node.id === "guardian") {
    const pending = state.pendingApprovals.length > 0;
    return pending ? "approval waiting" : `${state.rules.length} local rule${state.rules.length === 1 ? "" : "s"}`;
  }
  const events = eventsForEndpoint(state.events, node.endpoint);
  if (events.some((event) => event.status === "pending")) return "approval waiting";
  const findings = findingsForNode(state.findings, node);
  if (findings.some((finding) => !finding.pushed)) return "finding recorded";
  if (findings.some((finding) => finding.pushed)) return "virtual patch active";
  if (events.some((event) => event.status === "blocked")) return "blocked in demo";
  return "known route";
}

function StoryArtwork({ frame }: { frame: "discover" | "inspect" | "protect" }) {
  if (frame === "discover") {
    return (
      <svg className="story-artwork" viewBox="0 0 560 340" fill="none" aria-hidden="true">
        <path className="story-art-line line-one" d="M70 236C151 192 145 98 240 108S326 204 452 125" />
        <path className="story-art-line line-two" d="M70 236C175 274 177 302 286 266S360 166 452 125" />
        <path className="story-art-line line-three" d="M240 108C286 60 371 54 452 125" />
        <circle className="story-art-ring" cx="70" cy="236" r="21" />
        <circle className="story-art-dot" cx="70" cy="236" r="6" />
        <circle className="story-art-ring" cx="240" cy="108" r="17" />
        <circle className="story-art-dot" cx="240" cy="108" r="5" />
        <circle className="story-art-ring" cx="286" cy="266" r="14" />
        <circle className="story-art-dot" cx="286" cy="266" r="5" />
        <circle className="story-art-ring" cx="452" cy="125" r="23" />
        <circle className="story-art-dot" cx="452" cy="125" r="7" />
        <text x="43" y="282">ENTRY</text>
        <text x="214" y="76">STATE</text>
        <text x="260" y="304">ROUTE</text>
        <text x="422" y="87">ASSET</text>
      </svg>
    );
  }

  if (frame === "inspect") {
    return (
      <svg className="story-artwork" viewBox="0 0 560 340" fill="none" aria-hidden="true">
        <circle className="story-inspection-orbit" cx="280" cy="170" r="121" />
        <circle className="story-inspection-orbit orbit-two" cx="280" cy="170" r="91" />
        <path className="story-art-line line-one" d="M105 202C156 202 181 139 239 139" />
        <path className="story-art-line line-risk" d="M239 139C286 139 298 209 356 209" />
        <path className="story-art-line line-three" d="M356 209C398 209 422 164 458 164" />
        <circle className="story-art-ring" cx="105" cy="202" r="19" />
        <circle className="story-art-dot" cx="105" cy="202" r="6" />
        <circle className="story-art-ring risk-ring" cx="239" cy="139" r="21" />
        <circle className="story-art-dot risk-dot" cx="239" cy="139" r="7" />
        <circle className="story-art-ring" cx="356" cy="209" r="17" />
        <circle className="story-art-dot" cx="356" cy="209" r="5" />
        <circle className="story-art-ring" cx="458" cy="164" r="18" />
        <circle className="story-art-dot" cx="458" cy="164" r="6" />
        <text x="79" y="246">INPUT</text>
        <text x="206" y="105">FINDING</text>
        <text x="328" y="247">RULE CHECK</text>
        <text x="430" y="204">HANDLER</text>
      </svg>
    );
  }

  return (
    <svg className="story-artwork" viewBox="0 0 560 340" fill="none" aria-hidden="true">
      <circle className="story-protect-orbit" cx="280" cy="170" r="120" />
      <path className="story-art-line line-one" d="M90 170H221" />
      <path className="story-art-line line-protect" d="M221 170C265 170 270 170 309 170" />
      <path className="story-art-line line-three" d="M309 170H463" />
      <circle className="story-art-ring" cx="90" cy="170" r="19" />
      <circle className="story-art-dot" cx="90" cy="170" r="6" />
      <path className="story-shield" d="M281 91 337 114v42c0 46-22 72-56 91-34-19-56-45-56-91v-42l56-23Z" />
      <path className="story-shield-check" d="m259 169 16 16 31-34" />
      <circle className="story-art-ring" cx="463" cy="170" r="21" />
      <circle className="story-art-dot" cx="463" cy="170" r="7" />
      <text x="57" y="214">FINDING</text>
      <text x="243" y="282">VIRTUAL PATCH</text>
      <text x="430" y="214">DEMO ROUTE</text>
    </svg>
  );
}

function PathExplorer({ state }: { state: State }) {
  const [selectedId, setSelectedId] = useState("visitor");
  const [revealedIds, setRevealedIds] = useState<Set<string>>(() => new Set(["visitor"]));
  const [revealedEdges, setRevealedEdges] = useState<Set<string>>(() => new Set());
  const mapRef = useRef<HTMLDivElement>(null);
  const selectedNode = STORY_NODES.find((node) => node.id === selectedId) ?? STORY_NODES[0];
  useGSAP(
    () => {
      const paths = mapRef.current?.querySelectorAll<SVGPathElement>(".path-map-connection.is-revealed");
      if (!paths?.length) return;
      gsap.fromTo(
        paths,
        { strokeDashoffset: 240 },
        { strokeDashoffset: 0, duration: 0.68, stagger: 0.08, ease: "power2.out" },
      );
    },
    { scope: mapRef, dependencies: [revealedIds], revertOnUpdate: true },
  );

  const inspectNode = (id: string) => {
    setSelectedId(id);
    setRevealedIds((current) => {
      const next = new Set(current);
      next.add(id);
      STORY_EDGES.forEach((edge) => {
        if (edge.from === id) next.add(edge.to);
        if (edge.to === id) next.add(edge.from);
      });
      return next;
    });
    setRevealedEdges((current) => {
      const next = new Set(current);
      STORY_EDGES.forEach((edge) => {
        if (edge.from === id || edge.to === id) next.add(`${edge.from}:${edge.to}`);
      });
      return next;
    });
  };

  const advancePath = () => {
    const nextEdge = STORY_EDGES.find(
      (edge) => edge.from === selectedId && !revealedEdges.has(`${edge.from}:${edge.to}`),
    ) ?? STORY_EDGES.find(
      (edge) => edge.to === selectedId && !revealedEdges.has(`${edge.from}:${edge.to}`),
    );
    if (nextEdge) {
      const nextId = nextEdge.from === selectedId ? nextEdge.to : nextEdge.from;
      setSelectedId(nextId);
      setRevealedIds((current) => new Set([...current, nextEdge.from, nextEdge.to]));
      setRevealedEdges((current) => new Set([...current, `${nextEdge.from}:${nextEdge.to}`]));
    } else {
      const nodeWithConnection = STORY_EDGES.find(
        (edge) => edge.from === selectedId || edge.to === selectedId,
      );
      if (nodeWithConnection) {
        inspectNode(nodeWithConnection.from === selectedId ? nodeWithConnection.to : nodeWithConnection.from);
      }
    }
  };

  const selectedFindings = findingsForNode(state.findings, selectedNode);
  const selectedEvents = eventsForEndpoint(state.events, selectedNode.endpoint);

  return (
    <div className="path-experience">
      <div className="path-map-shell" ref={mapRef}>
        <div className="path-map-scroller">
          <div className="path-map">
            <svg className="path-map-lines" viewBox="0 0 1000 560" preserveAspectRatio="none" aria-hidden="true">
              {STORY_EDGES.map((edge) => {
                const from = STORY_NODES.find((node) => node.id === edge.from)!;
                const to = STORY_NODES.find((node) => node.id === edge.to)!;
                const x1 = from.x * 10;
                const y1 = from.y * 5.6;
                const x2 = to.x * 10;
                const y2 = to.y * 5.6;
                const curve = edge.curve * 1.3;
                const path = `M ${x1} ${y1} Q ${(x1 + x2) / 2 + curve} ${(y1 + y2) / 2 - curve} ${x2} ${y2}`;
                const finding = findingsForNode(state.findings, to).some((item) => !item.pushed);
                const revealed = revealedEdges.has(`${edge.from}:${edge.to}`);
                return (
                  <path
                    className={`path-map-connection${revealed ? " is-revealed" : ""}${finding ? " is-suspicious" : ""}${edge.from === selectedId || edge.to === selectedId ? " is-current" : ""}`}
                    key={`${edge.from}-${edge.to}`}
                    d={path}
                    pathLength="240"
                  />
                );
              })}
            </svg>
            {STORY_NODES.map((node, index) => {
              const findings = findingsForNode(state.findings, node);
              const hasFinding = findings.some((item) => !item.pushed);
              const pending = eventsForEndpoint(state.events, node.endpoint).some((event) => event.status === "pending");
              const revealed = revealedIds.has(node.id);
              return (
                <button
                  aria-pressed={node.id === selectedId}
                  className={`path-node${node.id === selectedId ? " is-selected" : ""}${revealed ? " is-seen" : ""}${hasFinding ? " has-finding" : ""}${pending ? " is-pending" : ""}`}
                  key={node.id}
                  onClick={() => inspectNode(node.id)}
                  style={{ left: `${node.x}%`, top: `${node.y}%`, "--node-index": index } as CSSProperties}
                >
                  <span className="path-node-index">{String(index + 1).padStart(2, "0")}</span>
                  <span className="path-node-point" />
                  <span className="path-node-copy">
                    <strong>{node.label}</strong>
                    <small>{node.kind}</small>
                  </span>
                </button>
              );
            })}
          </div>
        </div>
        <div className="path-map-caption">
          <span>Known app flows</span>
          <span>Click any point to reveal its connected handlers</span>
        </div>
      </div>

      <aside className="path-story" aria-live="polite">
        <div className="path-story-copy">
          <span className="story-kicker">{selectedNode.kind}</span>
          <h3>{selectedNode.label}</h3>
          <code>{selectedNode.route}</code>
          <p>{selectedNode.description}</p>
        </div>
        <div className="path-story-data">
          <span className="story-kicker">What the app knows</span>
          {selectedFindings.length ? (
            <ul>
              {selectedFindings.map((finding) => (
                <li key={finding.id}>
                  <span className={`finding-mark severity-${finding.severity}`} />
                  <span><strong>{finding.title}</strong><small>{finding.pushed ? "Virtual patch active on demo route" : "Finding recorded by HUNTER"}</small></span>
                </li>
              ))}
            </ul>
          ) : (
            <p>
              {selectedNode.endpoint
                ? "No finding is currently attached to this endpoint. Run HUNTER to update the local control-test state."
                : "This connection is from the existing application flow, not a live external crawl."}
            </p>
          )}
          {selectedEvents.length > 0 && (
            <p className="path-event-note">
              Latest local request: {selectedEvents[0].status} · {selectedEvents[0].kind}
            </p>
          )}
        </div>
        <div className="path-story-actions">
          <button className="story-action" onClick={advancePath}>
            Reveal a connected step <span aria-hidden="true">↗</span>
          </button>
          <button
            className="story-reset"
            onClick={() => {
              setSelectedId("visitor");
              setRevealedIds(new Set(["visitor"]));
              setRevealedEdges(new Set());
            }}
          >
            Start again
          </button>
        </div>
      </aside>
    </div>
  );
}

export default function ExperienceView({
  state,
  view,
  onOpenHunter,
  onOpenPaths,
  onOpenGuardian,
}: {
  state: State;
  view: StoryView;
  onOpenHunter: () => void;
  onOpenPaths: () => void;
  onOpenGuardian: () => void;
}) {
  const root = useRef<HTMLDivElement>(null);
  const findingCount = state.findings.length;
  const virtualPatchCount = state.rules.length;
  const blockedCount = state.events.filter((event) => event.status === "blocked").length;

  useGSAP(
    () => {
      if (view !== "world") return;
      root.current?.querySelectorAll<HTMLElement>(".story-beat").forEach((beat) => {
        const copy = beat.querySelector(".story-beat-copy");
        const artwork = beat.querySelector(".story-artwork-wrap");
        if (copy) {
          gsap.fromTo(
            copy,
            { y: 38, autoAlpha: 0 },
            {
              y: 0,
              autoAlpha: 1,
              duration: 0.8,
              ease: "power3.out",
              scrollTrigger: {
                trigger: beat,
                start: "top 78%",
                toggleActions: "play none none reverse",
              },
            },
          );
        }
        if (artwork) {
          gsap.fromTo(
            artwork,
            { y: 28, scale: 0.96, autoAlpha: 0 },
            {
              y: 0,
              scale: 1,
              autoAlpha: 1,
              duration: 1,
              ease: "power3.out",
              scrollTrigger: {
                trigger: beat,
                start: "top 74%",
                toggleActions: "play none none reverse",
              },
            },
          );
        }
      });
      ScrollTrigger.refresh();
    },
    { scope: root, dependencies: [view], revertOnUpdate: true },
  );

  if (view === "paths") {
    return (
      <div ref={root} className="experience-paths">
        <section className="paths-opening">
          <div className="paths-opening-copy">
            <span className="story-kicker">Follow a connection</span>
            <h1>Every click<br />leaves a trace.</h1>
            <p>
              Choose a point. HUNTERX will reveal the connected handlers and the findings already recorded along that path.
            </p>
          </div>
          <div className="paths-opening-aside">
            <span className="orbit-mark" aria-hidden="true">
              <i /><i /><i />
            </span>
            <p>These are the routes wired into this app. This is not a crawl of an external website.</p>
          </div>
        </section>
        <section className="paths-section" aria-label="Interactive click path explorer">
          <div className="paths-section-heading">
            <div>
              <span className="story-kicker">Interactive path review</span>
              <h2>Move through the system.</h2>
            </div>
            <div className="paths-live-data">
              <span>{findingCount} scan findings</span>
              <span>{blockedCount} local requests blocked</span>
              <span>{virtualPatchCount} virtual patches active</span>
            </div>
          </div>
          <PathExplorer state={state} />
          <p className="paths-honesty-note">
            No redirect history or threat geolocation is collected. GUARDIAN rules shown here apply only to the built-in demo handlers in this process.
          </p>
        </section>
        <div className="experience-end">
          <span>Keep the story moving.</span>
          <button className="story-action" onClick={onOpenHunter}>Run HUNTER <span aria-hidden="true">↗</span></button>
        </div>
      </div>
    );
  }

  return (
    <div ref={root} className="experience-world">
      <section className="world-hero" aria-labelledby="world-heading">
        <div className="world-hero-copy">
          <span className="story-kicker">HUNTERX · an interactive security story</span>
          <h1 id="world-heading">The world is alive.<br /><em>The network is connected.</em></h1>
          <p>Every click reveals a story. Follow the route, find the weak point, and see what GUARDIAN can protect.</p>
          <div className="world-hero-actions">
            <button className="story-action" onClick={onOpenPaths}>Explore the network <span aria-hidden="true">↗</span></button>
            <button className="story-link" onClick={onOpenHunter}>Start with HUNTER</button>
          </div>
          <div className="world-hero-foot">
            <span className="world-scroll-mark"><i /> Scroll to follow a request</span>
            <span>{state.scans.length ? `${state.scans.length} local scan${state.scans.length === 1 ? "" : "s"} recorded` : "No scan has run in this process yet"}</span>
          </div>
        </div>
        <div className="world-planet-caption">
          <span className="planet-caption-line" />
          <div>
            <strong>One connected world</strong>
            <small>Illustrative Earth · no threat locations plotted</small>
          </div>
        </div>
        <span className="world-coordinate" aria-hidden="true">A SYSTEM IN MOTION <i>—</i> 01</span>
      </section>

      <section className="world-intro story-beat" aria-labelledby="discover-heading">
        <div className="story-beat-copy">
          <span className="story-kicker">01 · Discovery</span>
          <h2 id="discover-heading">A click becomes<br />a path.</h2>
          <p>
            HUNTERX begins with the routes that actually exist in this app: the console, its state API, the demo targets, and the authorized read-only header check.
          </p>
          <button className="story-link" onClick={onOpenPaths}>Trace those routes <span aria-hidden="true">↗</span></button>
        </div>
        <div className="story-artwork-wrap">
          <StoryArtwork frame="discover" />
          <span className="story-art-caption">known routes · not a live crawl</span>
        </div>
      </section>

      <section className="world-inspect story-beat" aria-labelledby="inspect-heading">
        <div className="story-artwork-wrap">
          <StoryArtwork frame="inspect" />
          <span className="story-art-caption">{findingCount ? `${findingCount} HUNTER finding${findingCount === 1 ? "" : "s"} recorded` : "waiting for a HUNTER scan"}</span>
        </div>
        <div className="story-beat-copy">
          <span className="story-kicker">02 · Inspection</span>
          <h2 id="inspect-heading">{findingCount ? "The route tells\nits own story." : "Every weak point\nhas a context."}</h2>
          <p>
            {findingCount
              ? `${findingCount} finding${findingCount === 1 ? "" : "s"} currently connect${findingCount === 1 ? "s" : ""} to the built-in demo endpoints. Select a route to inspect its severity and remediation.`
              : "No findings are being invented for this view. Run the existing HUNTER scan to populate the app's real demo finding state."}
          </p>
          <button className="story-action" onClick={onOpenHunter}>{findingCount ? "Review scan findings" : "Open HUNTER"} <span aria-hidden="true">↗</span></button>
        </div>
      </section>

      <section className="world-protect story-beat" aria-labelledby="protect-heading">
        <div className="story-beat-copy">
          <span className="story-kicker">03 · Virtual protection</span>
          <h2 id="protect-heading">{virtualPatchCount ? "A rule changes\nthe route." : "Protection is a\nhuman decision."}</h2>
          <p>
            {virtualPatchCount
              ? `${virtualPatchCount} virtual rule${virtualPatchCount === 1 ? "" : "s"} currently run against the built-in demo endpoints in this process. They are not deployed to an external WAF.`
              : "GUARDIAN can block or hold test requests against the built-in demo handlers. Review each proposed virtual patch before treating it as protection."}
          </p>
          <button className="story-link" onClick={onOpenGuardian}>
            Open GUARDIAN <span aria-hidden="true">↗</span>
          </button>
        </div>
        <div className="story-artwork-wrap">
          <StoryArtwork frame="protect" />
          <span className="story-art-caption">local demo protection · not an external deployment</span>
        </div>
      </section>

      <section className="world-close">
        <span className="story-kicker">The next step is yours</span>
        <h2>Follow a connection.<br /><em>Find what it reveals.</em></h2>
        <div className="world-hero-actions">
          <button className="story-action" onClick={onOpenPaths}>Open click-path review <span aria-hidden="true">↗</span></button>
          <button className="story-link" onClick={onOpenHunter}>Run a HUNTER scan</button>
        </div>
      </section>
    </div>
  );
}
