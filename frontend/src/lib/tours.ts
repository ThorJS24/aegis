import { useSyncExternalStore } from "react";

export interface TourStep {
  /** Page to be on. The engine navigates there and waits for the target to appear. */
  route?: string;
  /** CSS selector of the element to spotlight. No selector (or not found) centres the card. */
  target?: string;
  title: string;
  body: string;
  place?: "right" | "left" | "top" | "bottom" | "auto";
  /** Runs when the step opens: click a node, switch a tab. Return a promise to wait for it. */
  before?: () => void | Promise<void>;
  /** Let the person click the highlighted element instead of dimming the whole page. */
  interactive?: boolean;
  /** For an interactive step: true once the person has done what the task asked. Next stays locked until then (or until they press "Do it for me"). */
  expect?: () => boolean;
  /** Used instead of `target` on screens narrower than the desktop sidebar, where the sidebar is hidden. */
  mobileTarget?: string;
  /** A short instruction shown under the text, e.g. "Click the device". */
  task?: string;
  cta?: { label: string; to: string };
}
export interface Tour { id: string; title: string; blurb: string; minutes: number; icon: "compass" | "network" | "layers" | "radar"; steps: TourStep[] }

// dispatch rather than .click(): SVG elements (the architecture boxes) have no click() method
const click = (sel: string) => () => { document.querySelector(sel)?.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true })); };
const wait = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));
const clickTab = (name: string) => async () => { await wait(120); [...document.querySelectorAll<HTMLElement>('[role="tab"]')].find((t) => t.textContent?.trim().startsWith(name))?.click(); };
const node = (id: string) => `.react-flow__node[data-id="${id}"]`;

export const TOURS: Tour[] = [
  {
    id: "platform", title: "Meet Aegis", icon: "compass", minutes: 3,
    blurb: "A quick lap of the product: where risks, controls, detection and the legal clocks live, and how they feed each other.",
    steps: [
      { route: "/", title: "One picture of your security", body: "Everything on this page is calculated from your answers, your network and the live event stream. Nothing here is typed in by hand, so it moves when the world does.", place: "auto" },
      { route: "/", target: '[data-tour="live"]', title: "The live feed", body: "This pulse is the real-time channel. Events from the app itself, your devices and the simulator arrive here, and alerts raised from them show up on every open page without a refresh.", place: "bottom" },
      { route: "/", target: 'aside nav a[href="/framework/risks"]', mobileTarget: '[data-tour="menu"]', title: "Risks and controls", body: "The framework side: a risk register, 100+ controls rated on a 1 to 5 maturity scale, ISO 27001 and NIST mapping, policies and a roadmap. Rate a control and every score downstream recalculates.", place: "right" },
      { route: "/", target: 'aside nav a[href="/network"]', mobileTarget: '[data-tour="menu"]', title: "The network", body: "Draw how your organisation is connected. Aegis finds flat networks, exposed admin ports and missing sensors, and every device on the map has firmware and a console you can open.", place: "right", cta: { label: "Take the device tour", to: "/learn?tour=network" } },
      { route: "/", target: 'aside nav a[href="/siem"]', mobileTarget: '[data-tour="menu"]', title: "Detection", body: "The SIEM turns events into alerts with rules, correlation and three trained models, then maps them to MITRE ATT&CK. Critical alerts open an incident automatically.", place: "right" },
      { route: "/", target: 'aside nav a[href="/incidents"]', mobileTarget: '[data-tour="menu"]', title: "Incidents and the legal clocks", body: "A serious incident starts two real countdowns: six hours to report to CERT-In and 72 hours for the data protection board when personal data is involved.", place: "right" },
      { route: "/", target: 'aside nav a[href="/audit"]', mobileTarget: '[data-tour="menu"]', title: "Proof you can hand over", body: "Every action is written to a hash-chained, signed audit log. Tamper with one row and the chain breaks at that exact row.", place: "right" },
      { route: "/", target: 'aside nav a[href="/architecture"]', mobileTarget: '[data-tour="menu"]', title: "And how it is built", body: "The tech stack page shows the system as diagrams: click the database for a live schema, the API for every endpoint, the shield for the request pipeline.", place: "right", cta: { label: "Open the tech stack", to: "/architecture" } },
    ],
  },
  {
    id: "network", title: "Network and device lab", icon: "network", minutes: 4,
    blurb: "Pick a device on the map, read its firmware, open its console, and fix what is wrong. You do the clicking.",
    steps: [
      { route: "/network", target: ".react-flow", title: "A network you can read", body: "Each box is a device with its own drawing, a coloured zone stripe and a status light. Red means Aegis found a serious problem there. Dashed red lines are links on risky ports.", place: "top" },
      { route: "/network", target: '[data-tour="map-templates"]', title: "Start from a weak network", body: "This sample is deliberately flat and exposed. Switch to the recommended design later and watch every light turn green.", place: "bottom" },
      { route: "/network", target: node("cam"), title: "Select the cameras", body: "Click the Campus cameras. A panel opens on the right with everything about this device.", interactive: true, task: "Click the camera node", place: "right", before: click(node("cam")), expect: () => !!document.querySelector(`${node("cam")}.selected`) },
      { route: "/network", target: '[data-tour="device-hero"]', title: "A device with a history", body: "Each device has a unique serial, address and uptime, plus the services it listens on. These cameras sit on the corporate LAN with Telnet open, which is why they are flagged.", place: "left", before: clickTab("Device") },
      { route: "/network", target: '[data-tour="device-tabs"]', title: "Read the firmware", body: "The Firmware tab shows the chain of trust at boot, then every component inside the image. The old OpenSSL here is in the Heartbleed range. Press Simulate firmware update to patch it and watch the light change.", place: "left", before: clickTab("Firmware") },
      { route: "/network", target: '[data-tour="device-tabs"]', title: "Open the console", body: "A simulated shell into this device. Try audit, ports and ss -tlnp. Output is built from the device and from the map, so rewire the network and the answers change. Tab completes, the arrow keys recall history.", place: "left", before: clickTab("Console") },
      { route: "/network", target: node("net"), title: "Now be the attacker", body: "Select the Internet node. Its console is an attacker workstation. Run nmap all and see exactly what the firewall lets through, then compare with what the findings list says should be closed.", interactive: true, task: "Click Internet, then run nmap all", place: "right", before: click(node("net")), expect: () => (document.querySelector('[role="log"]')?.textContent ?? "").includes("Starting scan") },
      { route: "/network", target: '[data-tour="map-side"]', title: "Fix it at the design level", body: "Individual patches help, but the lasting fix is segmentation. The Recommended: segmented template shows the target design with zones, default-deny rules and sensors.", place: "left", before: clickTab("Findings") },
    ],
  },
  {
    id: "stack", title: "How it is built", icon: "layers", minutes: 3,
    blurb: "The whole system as diagrams. Click a layer to open it: live database schema, every API endpoint, the request shield.",
    steps: [
      { route: "/architecture?open=crypto", target: '[data-tour="arch-head"]', title: "The system on one page", body: "Below, the browser is on the left, the data stores on the right, and the layers a request crosses sit in between. Every box is clickable.", place: "bottom" },
      { route: "/architecture", target: '[data-tour="arch-map"] [data-node="db"]', title: "Open the database", body: "This opens an entity diagram built from the running database, not a drawing. Solid lines are enforced foreign keys; dashed lines are links the code follows but the database does not enforce.", interactive: true, task: "Click Database", place: "bottom", before: click('[data-tour="arch-map"] [data-node="db"]'), expect: () => document.querySelector('[data-node="db"]')?.getAttribute("aria-pressed") === "true" },
      { route: "/architecture", target: '[data-tour="arch-tools"]', title: "Drag, filter, inspect", body: "Filter by domain, search a table, click one to see its columns and what it links to. Row counts are live.", place: "top" },
      { route: "/architecture", target: '[data-tour="arch-map"] [data-node="api"]', title: "Open the API", body: "Every endpoint, grouped by area, with the role it needs, the body it accepts and what it returns. Safe GET endpoints can be run right here.", interactive: true, task: "Click API", place: "bottom", before: click('[data-tour="arch-map"] [data-node="api"]'), expect: () => document.querySelector('[data-node="api"]')?.getAttribute("aria-pressed") === "true" },
      { route: "/architecture", target: '[data-tour="arch-map"] [data-node="shield"]', title: "Watch a request being judged", body: "The shield is the first code every request meets. Open it and send a clean request, then an attack, and follow where each one stops.", interactive: true, task: "Click Shield", place: "bottom", before: click('[data-tour="arch-map"] [data-node="shield"]'), expect: () => document.querySelector('[data-node="shield"]')?.getAttribute("aria-pressed") === "true" },
    ],
  },
];

/* ------------------------------------------------------------ tiny store */
interface State { id: string | null; step: number; auto: number }
let state: State = { id: null, step: 0, auto: 0 };
const subs = new Set<() => void>();
const KEY = "aegis-tour-live";
const set = (s: State) => {
  state = s; subs.forEach((f) => { f(); });
  try { if (s.id && !s.auto) sessionStorage.setItem(KEY, JSON.stringify({ id: s.id, step: s.step })); else sessionStorage.removeItem(KEY); } catch { /* storage unavailable */ }
};
export const tourStore = {
  /** After a reload in the middle of a tour, pick it up where it was (not for presenter mode, which restarts on purpose). */
  resume: () => { try { const r = JSON.parse(sessionStorage.getItem(KEY) ?? "null"); if (r && TOURS.some((t) => t.id === r.id) && !state.id) set({ id: r.id, step: r.step, auto: 0 }); } catch { /* ignore */ } },
  /** `auto` > 0 advances by itself every that many milliseconds (presenter mode). */
  start: (id: string, step = 0, auto = 0) => set({ id, step, auto }),
  go: (step: number) => set({ ...state, step }),
  stop: () => set({ id: null, step: 0, auto: 0 }),
  done: (id: string) => { try { const d = new Set<string>(JSON.parse(localStorage.getItem("aegis-tours-done") ?? "[]")); d.add(id); localStorage.setItem("aegis-tours-done", JSON.stringify([...d])); } catch { /* storage unavailable */ } },
  finished: (): string[] => { try { return JSON.parse(localStorage.getItem("aegis-tours-done") ?? "[]"); } catch { return []; } },
};
export const useTourState = () => useSyncExternalStore((f) => { subs.add(f); return () => subs.delete(f); }, () => state);
