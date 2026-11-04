import { useSyncExternalStore } from "react";
import { post } from "./api";
import { LESSONS } from "./lessons";
import { goTo } from "./nav";
import { tourStore } from "./tours";

interface Ctx { wait: (ms: number) => Promise<void>; tourDone: () => Promise<void> }
export interface Part { id: string; label: string; note: string; seconds: number; live?: boolean; run: (c: Ctx) => Promise<void> }
export interface PresenterState { running: boolean; paused: boolean; seg: number; total: number; label: string; note: string; startedAt: number }

let state: PresenterState = { running: false, paused: false, seg: 0, total: 0, label: "", note: "", startedAt: 0 };
const subs = new Set<() => void>();
const channel = typeof BroadcastChannel !== "undefined" ? new BroadcastChannel("aegis-presenter") : null;
const set = (s: Partial<PresenterState>) => { state = { ...state, ...s }; subs.forEach((f) => f()); channel?.postMessage(state); };
export const usePresenter = () => useSyncExternalStore((f) => { subs.add(f); return () => subs.delete(f); }, () => state);
/** For the speaker-notes window: follows the presenter in another tab. */
export const listenPresenter = (fn: (s: PresenterState) => void) => { const h = (e: MessageEvent) => fn(e.data as PresenterState); channel?.addEventListener("message", h); return () => channel?.removeEventListener("message", h); };

let cancelled = false, skip = false;
const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));
const click = (sel: string, text?: RegExp) => { const els = [...document.querySelectorAll<HTMLElement>(sel)]; (text ? els.find((e) => text.test(e.textContent ?? "")) : els[0])?.click(); };
const lessonMs = (id: string, defended = false) => { const l = LESSONS.find((x) => x.id === id)!; return (defended ? l.defended.phases : l.phases).length * 5800 + 600; };

/** The parts of the reel. Each has talking points for the speaker-notes window. */
export const PARTS: Part[] = [
  { id: "tour", label: "Tour of the product", seconds: 52, run: async (c) => { tourStore.start("platform", 0, 6500); await c.tourDone(); },
    note: "Everything here is calculated from answers, the network and the live stream. Point out the Learn group, the live pulse in the header, and that critical alerts open incidents with legal clocks." },
  { id: "lesson", label: "Attack lesson: phishing to data theft", seconds: 30, run: async (c) => { goTo("/learn?lesson=phishing"); await c.wait(1500); await c.wait(lessonMs("phishing")); },
    note: "Walk the chain: look-alike mail, a click, a login from another country, a 1.8 GB download. No single event is dramatic; joined together they are an incident. Note the cause list: weak mail controls, no second factor, no watching for bulk downloads." },
  { id: "defended", label: "The same attack, with defences", seconds: 18, run: async (c) => { click('[role="radio"]', /With defences/); await c.wait(lessonMs("phishing", true)); },
    note: "Three cheap controls each break the chain at a different link: DMARC reject, link blocking, and a passkey. Defence in depth means the attacker has to beat all of them." },
  { id: "devices", label: "Device lab tour", seconds: 60, run: async (c) => { tourStore.start("network", 0, 7500); await c.tourDone(); },
    note: "Every device has firmware, services and a console. The cameras run a Heartbleed-range OpenSSL and Telnet. The attacker console's nmap shows what the firewall really exposes." },
  { id: "map", label: "An attack on this network", seconds: 30, run: async (c) => { goTo("/network"); await c.wait(1800); click("button", /Play an attack here/); await c.wait(lessonMs("brute-force") + 500); click("button[aria-label='Close playback']"); },
    note: "The same lesson, now along this organisation's real links and devices. Parts of the story with no match on the map are named, for example a missing detection sensor, which is itself a finding." },
  { id: "compare", label: "Your map against the recommended design", seconds: 24, run: async (c) => { goTo("/network"); await c.wait(1800); click("button", /Compare with the recommended design/); await c.wait(lessonMs("brute-force") + 500); click("button[aria-label='Close comparison']"); },
    note: "Left: the map as it is, with no defences. Right: the recommended segmented design with them. The point is that segmentation is what turns a breach into a contained event." },
  { id: "live", label: "A real attack through the detection engine", seconds: 24, live: true, run: async (c) => { try { await post("/api/siem/simulate", { scenario: "phishing_chain" }); } catch { /* a viewer cannot run it; carry on */ } goTo("/siem"); await c.wait(14000); goTo("/incidents"); await c.wait(9000); },
    note: "This is the real pipeline, not an animation. Events stream in, the chain is correlated, an incident opens with the CERT-In and DPDP clocks, and the attack path appears on the ATT&CK tactics." },
  { id: "stack", label: "How it is built", seconds: 37, run: async (c) => { tourStore.start("stack", 0, 7000); await c.tourDone(); },
    note: "The diagrams are read from the running system: the schema from the database, the endpoints from the route table. Nothing is drawn by hand, so it cannot drift." },
  { id: "shield", label: "The request shield", seconds: 20, run: async (c) => { goTo("/architecture?open=shield"); await c.wait(1500); click("button", /Send it/); await c.wait(6500); click('[role="radio"]', /Viewer deletes data/); await c.wait(1800); click("button", /Send it|Send again/); await c.wait(7000); },
    note: "Eight stages in order. An injection dies at the signature stage; a viewer deleting data passes the shield but not the role check. Each refusal is audited." },
];

/** Presenter mode: plays the product like a demo reel (tours, lessons, the map, the stack) with nothing for the audience to click. Read-only unless the live attack is included. */
export const presenter = {
  /** `only` picks parts by id (all but the live attack by default); `live` adds the real attack. */
  start(opts: { live?: boolean; only?: string[] } = {}) {
    if (state.running) return;
    const parts = PARTS.filter((p) => (opts.only ? opts.only.includes(p.id) : !p.live) && (!p.live || opts.live));
    if (!parts.length) return;
    cancelled = false; skip = false;
    set({ running: true, paused: false, seg: 0, total: parts.length, label: parts[0].label, note: parts[0].note, startedAt: Date.now() });
    const wait = async (ms: number) => { let left = ms; while (left > 0 && !cancelled && !skip) { await sleep(200); if (!state.paused) left -= 200; } };
    const tourDone = async () => { await sleep(600); while (!cancelled && !skip && document.querySelector('[role="dialog"][aria-label*=", step "]')) await sleep(300); };
    (async () => {
      for (let i = 0; i < parts.length && !cancelled; i++) {
        skip = false; set({ seg: i, label: parts[i].label, note: parts[i].note });
        try { await parts[i].run({ wait, tourDone }); } catch { /* a missing element must not stop the show */ }
        tourStore.stop();
      }
      set({ running: false, paused: false });
    })();
  },
  pause: () => set({ paused: !state.paused }),
  skip: () => { skip = true; tourStore.stop(); },
  stop: () => { cancelled = true; skip = true; tourStore.stop(); set({ running: false, paused: false }); },
};
