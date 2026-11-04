import { useSyncExternalStore } from "react";
import { post } from "./api";
import { goTo } from "./nav";
import { TOURS, tourStore } from "./tours";

/**
 * Presenter mode plays the product like a demo reel. Each part is plain data: a list of steps that a small interpreter runs.
 * Clicks name an element by its `data-present` attribute rather than by the words on a button, so rewording a label cannot
 * quietly break the demo (a unit test checks that every target named here exists in the code), and lesson text is loaded
 * only when a lesson step actually runs, so it stays out of the main bundle.
 */
export type Step =
  | { do: "go"; to: string }
  | { do: "wait"; ms: number }
  | { do: "lesson"; id: string; defended?: boolean }          // wait while the lesson on screen plays, one step at a time
  | { do: "tour"; id: string; every: number }                 // start a tour that advances by itself, wait until it ends
  | { do: "click"; target: string }                           // click the element marked data-present="target"
  | { do: "simulate"; scenario: string };                     // start a simulator scenario (a viewer cannot; that is ignored)
export interface Part { id: string; label: string; note: string; live?: boolean; steps: Step[] }
export interface PresenterState { running: boolean; paused: boolean; seg: number; total: number; label: string; note: string; startedAt: number; skipped: string[] }

const LESSON_STEP_MS = 5800, SETTLE_MS = 1500;

export const PARTS: Part[] = [
  { id: "tour", label: "Tour of the product", steps: [{ do: "tour", id: "platform", every: 6500 }],
    note: "Everything here is calculated from answers, the network and the live stream. Point out the Learn group, the live pulse in the header, and that critical alerts open incidents with legal clocks." },
  { id: "lesson", label: "Attack lesson: phishing to data theft", steps: [{ do: "go", to: "/learn?lesson=phishing" }, { do: "wait", ms: 1500 }, { do: "lesson", id: "phishing" }],
    note: "Walk the chain: look-alike mail, a click, a login from another country, a 1.8 GB download. No single event is dramatic; joined together they are an incident. Note the cause list: weak mail controls, no second factor, no watching for bulk downloads." },
  { id: "defended", label: "The same attack, with defences", steps: [{ do: "click", target: "defences-on" }, { do: "lesson", id: "phishing", defended: true }],
    note: "Three cheap controls each break the chain at a different link: DMARC reject, link blocking, and a passkey. Defence in depth means the attacker has to beat all of them." },
  { id: "devices", label: "Device lab tour", steps: [{ do: "tour", id: "network", every: 7500 }],
    note: "Every device has firmware, services and a console. The cameras run a Heartbleed-range OpenSSL and Telnet. The attacker console's nmap shows what the firewall really exposes." },
  { id: "map", label: "An attack on this network", steps: [{ do: "go", to: "/network" }, { do: "wait", ms: 1800 }, { do: "click", target: "map-play" }, { do: "lesson", id: "brute-force" }, { do: "wait", ms: 500 }, { do: "click", target: "map-play-close" }],
    note: "The same lesson, now along this organisation's real links and devices. Parts of the story with no match on the map are named, for example a missing detection sensor, which is itself a finding." },
  { id: "compare", label: "Your map against the recommended design", steps: [{ do: "go", to: "/network" }, { do: "wait", ms: 1800 }, { do: "click", target: "map-compare" }, { do: "lesson", id: "brute-force" }, { do: "wait", ms: 500 }, { do: "click", target: "map-compare-close" }],
    note: "Left: the map as it is, with no defences. Right: the recommended segmented design with them. The point is that segmentation is what turns a breach into a contained event." },
  { id: "live", label: "A real attack through the detection engine", live: true, steps: [{ do: "simulate", scenario: "phishing_chain" }, { do: "go", to: "/siem" }, { do: "wait", ms: 14000 }, { do: "go", to: "/incidents" }, { do: "wait", ms: 9000 }],
    note: "This is the real pipeline, not an animation. Events stream in, the chain is correlated, an incident opens with the CERT-In and DPDP clocks, and the attack path appears on the ATT&CK tactics." },
  { id: "stack", label: "How it is built", steps: [{ do: "tour", id: "stack", every: 7000 }],
    note: "The diagrams are read from the running system: the schema from the database, the endpoints from the route table. Nothing is drawn by hand, so it cannot drift." },
  { id: "shield", label: "The request shield", steps: [{ do: "go", to: "/architecture?open=shield" }, { do: "wait", ms: 1500 }, { do: "click", target: "shield-send" }, { do: "wait", ms: 6500 }, { do: "click", target: "shield-req-viewer-deletes-data" }, { do: "wait", ms: 1800 }, { do: "click", target: "shield-send" }, { do: "wait", ms: 7000 }],
    note: "Eight stages in order. An injection dies at the signature stage; a viewer deleting data passes the shield but not the role check. Each refusal is audited." },
];

/** How long a part runs, from its steps. `phases` says how many steps a lesson has (the caller already has the lessons loaded). */
export function partSeconds(p: Part, phases: (lessonId: string, defended: boolean) => number): number {
  let ms = 0;
  for (const s of p.steps) {
    if (s.do === "wait") ms += s.ms;
    else if (s.do === "go") ms += SETTLE_MS;
    else if (s.do === "lesson") ms += phases(s.id, !!s.defended) * LESSON_STEP_MS + 600;
    else if (s.do === "tour") ms += (TOURS.find((t) => t.id === s.id)?.steps.length ?? 0) * s.every + 600;
    else if (s.do === "click") ms += 300;
  }
  return Math.round(ms / 1000);
}

let state: PresenterState = { running: false, paused: false, seg: 0, total: 0, label: "", note: "", startedAt: 0, skipped: [] };
const subs = new Set<() => void>();
const channel = typeof BroadcastChannel !== "undefined" ? new BroadcastChannel("aegis-presenter") : null;
const set = (s: Partial<PresenterState>) => { state = { ...state, ...s }; subs.forEach((f) => { f(); }); channel?.postMessage(state); };
export const usePresenter = () => useSyncExternalStore((f) => { subs.add(f); return () => subs.delete(f); }, () => state);
/** For the speaker-notes window: follows the presenter in another tab. */
export const listenPresenter = (fn: (s: PresenterState) => void) => { const h = (e: MessageEvent) => fn(e.data as PresenterState); channel?.addEventListener("message", h); return () => channel?.removeEventListener("message", h); };

let cancelled = false, skip = false;
const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

/** Wait that stops early when the presentation is skipped or ended, and does not run down while paused. */
async function wait(ms: number) {
  let left = ms;
  while (left > 0 && !cancelled && !skip) { await sleep(200); if (!state.paused) left -= 200; }
}

async function run(step: Step, missing: string[]) {
  switch (step.do) {
    case "go": goTo(step.to); await wait(SETTLE_MS); break;
    case "wait": await wait(step.ms); break;
    case "lesson": { const { LESSONS } = await import("./lessons"); const l = LESSONS.find((x) => x.id === step.id); await wait((l ? (step.defended ? l.defended.phases : l.phases).length : 5) * LESSON_STEP_MS + 600); break; }
    case "tour": tourStore.start(step.id, 0, step.every); await sleep(600); while (!cancelled && !skip && document.querySelector('[role="dialog"][aria-label*=", step "]')) await sleep(300); break;
    case "click": { const el = document.querySelector<HTMLElement>(`[data-present="${step.target}"]`); if (el) el.click(); else missing.push(step.target); await wait(300); break; }
    case "simulate": try { await post("/api/siem/simulate", { scenario: step.scenario }); } catch { /* a viewer cannot run it; carry on */ } break;
  }
}

export const presenter = {
  /** `only` picks parts by id (all but the live attack by default); `live` adds the real attack. */
  start(opts: { live?: boolean; only?: string[] } = {}) {
    if (state.running) return;
    const parts = PARTS.filter((p) => (opts.only ? opts.only.includes(p.id) : !p.live) && (!p.live || opts.live));
    if (!parts.length) return;
    cancelled = false; skip = false;
    set({ running: true, paused: false, seg: 0, total: parts.length, label: parts[0].label, note: parts[0].note, startedAt: Date.now(), skipped: [] });
    (async () => {
      const missing: string[] = [];
      for (let i = 0; i < parts.length && !cancelled; i++) {
        skip = false; set({ seg: i, label: parts[i].label, note: parts[i].note });
        for (const step of parts[i].steps) {
          if (cancelled || skip) break;
          try { await run(step, missing); } catch { /* one failed step must not stop the show */ }
        }
        tourStore.stop();
      }
      set({ running: false, paused: false, skipped: missing });
    })();
  },
  pause: () => set({ paused: !state.paused }),
  skip: () => { skip = true; tourStore.stop(); },
  stop: () => { cancelled = true; skip = true; tourStore.stop(); set({ running: false, paused: false }); },
};
