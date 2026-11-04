import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { useToast } from "../components/ui";
import { post, del } from "./api";
import { addNote, linkForTopics } from "./notifications";

/** One browser tab follows one stream of everything anyone does (see backend/app/live.py). */
const bus = new EventTarget();

export interface ChangeEvent { kind: "change"; id: number; topics: string[]; text: string; actor: string; event: string }
export interface PostureEvent { kind: "posture"; id: number; posture: number; was: number; delta: number; residual: number; residual_delta: number; because: string }
export interface SelfcheckEvent { kind: "selfcheck"; id: number; counts: Record<string, number>; text: string }
export interface StoryStep { key: string; title: string; status: "waiting" | "running" | "done" | "skipped" | "failed"; text: string; link: string; at: number | null }
export interface StoryState { id: number; running: boolean; started?: number | null; by?: string; steps: StoryStep[] }
export interface StoryEvent extends StoryState { kind: "story" }
type Events = { change: ChangeEvent; posture: PostureEvent; selfcheck: SelfcheckEvent; story: StoryEvent };

/** Subscribe to one kind of live event from any component. */
export function useLiveEvent<K extends keyof Events>(kind: K, handler: (e: Events[K]) => void) {
  useEffect(() => {
    const fn = (e: Event) => handler((e as CustomEvent<Events[K]>).detail);
    bus.addEventListener(kind, fn);
    return () => bus.removeEventListener(kind, fn);
  }, [kind, handler]);
}

/** Mounted once, in the layout: opens the stream, refreshes the screens an action touched, and says who did what. */
export function useLiveFeed(myId: number) {
  const qc = useQueryClient();
  const toast = useToast();
  useEffect(() => {
    const es = new EventSource("/api/live/stream");
    const pending = new Set<string>();
    let timer: number | undefined;
    let lastToast = { text: "", at: 0 };
    const flush = () => { for (const k of pending) qc.invalidateQueries({ queryKey: [k] }); pending.clear(); };
    es.addEventListener("live", (m) => {
      const e = JSON.parse((m as MessageEvent).data) as Events[keyof Events];
      bus.dispatchEvent(new CustomEvent(e.kind, { detail: e }));
      if (e.kind === "change") {
        e.topics.forEach((t) => { pending.add(t); });
        window.clearTimeout(timer);
        timer = window.setTimeout(flush, 400);  // a burst of changes refreshes each screen once
        if (e.actor !== `user:${myId}` && !(e.text === lastToast.text && Date.now() - lastToast.at < 2500)) {
          lastToast = { text: e.text, at: Date.now() };
          toast(e.text, "info");
          addNote({ text: e.text, tone: "info", link: linkForTopics(e.topics) });
        }
      } else if (e.kind === "posture") {
        addNote({ text: `Posture ${e.was} to ${e.posture} (${e.delta > 0 ? "+" : ""}${e.delta}) after ${e.because}`, tone: e.delta < 0 ? "alert" : "ok", link: "/" });
      } else if (e.kind === "selfcheck") {
        if ((e.counts.fail ?? 0) > 0) addNote({ text: `Self-checks: ${e.counts.fail} failing, ${e.counts.warn ?? 0} warning`, tone: "alert", link: "/framework/selfchecks" });
        for (const k of ["selfchecks", "inbox"]) qc.invalidateQueries({ queryKey: [k] });
      } else if (e.kind === "story") {
        qc.setQueryData(["story"], { id: e.id, running: e.running, steps: e.steps });
        for (const k of ["incidents", "alerts", "overview", "siem-stats", "inbox"]) qc.invalidateQueries({ queryKey: [k] });
      }
    });
    return () => { es.close(); window.clearTimeout(timer); };
  }, [qc, toast, myId]);
}

export interface Other { username: string; editing: number }

/** Tell the server this record is open (and whether it is being edited) and learn who else has it open. */
export function usePresence(resource: string | null, editing = false): Other[] {
  const [others, setOthers] = useState<Other[]>([]);
  useEffect(() => {
    if (!resource) { setOthers([]); return; }
    let alive = true;
    const beat = () => post<{ others: Other[] }>("/api/presence", { resource, editing }).then((r) => alive && setOthers(r.others)).catch(() => {});
    beat();
    const t = window.setInterval(beat, 10_000);
    return () => { alive = false; window.clearInterval(t); del(`/api/presence?resource=${encodeURIComponent(resource)}`).catch(() => {}); };
  }, [resource, editing]);
  return others;
}
