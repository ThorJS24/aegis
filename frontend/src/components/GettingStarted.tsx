import { useQuery } from "@tanstack/react-query";
import { ArrowRight, Check, X } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import { get } from "../lib/api";
import { useAssets, useMySecurity, useVendors } from "../lib/queries";
import { tourStore } from "../lib/tours";
import type { Me, Overview } from "../lib/types";
import { Bar, Card, cx } from "./ui";

interface Step { id: string; title: string; why: string; to: string; done: boolean }
const KEY = "aegis-getting-started";

/** The first things worth doing, ticked off from real data rather than by hand. Hides itself when finished or dismissed. */
export function GettingStarted({ me, overview }: { me: Me; overview: Overview }) {
  const [hidden, setHidden] = useState(() => { try { return localStorage.getItem(KEY) === "off"; } catch { return false; } });
  const { data: assets } = useAssets();
  const { data: vendors } = useVendors();
  const { data: sec } = useMySecurity();
  const { data: notify } = useQuery({ queryKey: ["notify"], queryFn: () => get<{ webhook_url: string; smtp_host: string; smtp_to: string }>("/api/settings/notify"), enabled: me.role === "admin" });
  const { data: checks } = useQuery({ queryKey: ["selfchecks"], queryFn: () => get<{ checks: { id: string; status: string }[] }>("/api/selfchecks") });
  const LAST = "aegis-gs-last";
  const wasShown = (() => { try { return localStorage.getItem(LAST) !== "0"; } catch { return false; } })();
  if (hidden || me.role === "viewer") return null;
  // while its data loads, keep the card's space if it was showing last time, so the cards below do not jump down when it arrives
  if (!assets || !vendors || !sec) return wasShown ? <div aria-hidden className="h-[188px]" /> : null;

  const steps: Step[] = [
    { id: "tour", title: "Take the two-minute tour", why: "A spotlight walk through the screens that matter, with attack lessons and a tech-stack map to follow.", to: "/learn?tour=platform", done: tourStore.finished().includes("platform") },
    { id: "mfa", title: "Turn on two-step verification", why: "Stolen passwords are the most common way in.", to: "/settings", done: !!(sec.mfa_enabled || me.passkeys || me.sso) },
    { id: "controls", title: "Rate your controls", why: "The score, risks and roadmap are only as good as the answers. Aim for at least half.", to: "/framework/controls", done: overview.assessed >= Math.ceil(overview.controls_total / 2) },
    { id: "assets", title: "List your important assets", why: "Critical assets raise the impact of related risks, so the register reflects your real exposure.", to: "/assets", done: assets.assets.length >= 3 },
    { id: "vendors", title: "Add the vendors that hold your data", why: "You stay responsible for data your vendors handle.", to: "/assets", done: vendors.length >= 1 },
    ...(me.role === "admin" ? [{ id: "notify", title: "Make alerts reach you", why: "A critical alert that nobody sees is no use. Add an e-mail or chat webhook.", to: "/settings", done: !!(notify && (notify.webhook_url || (notify.smtp_host && notify.smtp_to))) }] : []),
    { id: "backup", title: "Make a first backup", why: "Test the way back before you need it.", to: "/settings", done: checks?.checks.find((c) => c.id === "backup")?.status === "pass" },
  ];
  const done = steps.filter((s) => s.done).length;
  try { localStorage.setItem(LAST, done === steps.length ? "0" : "1"); } catch { /* ignore */ }
  if (done === steps.length) return null;
  const next = steps.find((s) => !s.done)!;
  return (
    <Card className="p-5" aria-label="Getting started">
      <div className="flex items-start justify-between gap-4">
        <div><h2 className="font-semibold">Getting started</h2><p className="text-sm text-muted mt-0.5">{done} of {steps.length} done. Next: <Link to={next.to} className="text-brand hover:underline">{next.title}</Link></p></div>
        <button type="button" aria-label="Hide getting started" title="Hide" onClick={() => { setHidden(true); try { localStorage.setItem(KEY, "off"); } catch { /* ignore */ } }} className="size-8 grid place-items-center rounded-lg text-muted hover:bg-surface2"><X size={15} /></button>
      </div>
      <Bar value={(done / steps.length) * 100} className="mt-3" height={5} />
      <ol className="mt-4 -mx-2 grid sm:grid-cols-2 gap-x-4 gap-y-1">
        {steps.map((s) => (
          <li key={s.id}>
            <Link to={s.to} className="flex items-start gap-3 rounded-lg px-2 py-2 hover:bg-surface2">
              <span aria-hidden className={cx("mt-0.5 size-5 rounded-full grid place-items-center shrink-0 border", s.done ? "bg-low border-low text-white" : "border-line")}>{s.done && <Check size={12} strokeWidth={3} />}</span>
              <span className="min-w-0 flex-1"><span className={cx("block text-sm", s.done && "line-through text-muted")}>{s.title}<span className="sr-only">{s.done ? " (done)" : " (to do)"}</span></span>{!s.done && <span className="block text-xs text-muted mt-0.5">{s.why}</span>}</span>
              {!s.done && <ArrowRight size={14} className="mt-1 text-muted shrink-0" />}
            </Link>
          </li>
        ))}
      </ol>
    </Card>
  );
}
