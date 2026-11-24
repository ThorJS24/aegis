import { Maximize2, Minimize2, Moon, Sun } from "lucide-react";
import { useEffect, useState } from "react";
import { useParams } from "react-router";
import { BriefingScreen } from "../components/BriefingView";
import { ApiError } from "../lib/api";
import type { BriefingData } from "../lib/briefing";
import { useTheme } from "../lib/state";

/** Reachable only through the secret link an administrator made for one audience. It shows what was chosen for that audience and nothing else. */
export default function PublicBriefing() {
  const { token } = useParams();
  const { theme, toggle } = useTheme();
  const [present, setPresent] = useState(false);
  useEffect(() => {
    const el = document.documentElement;
    if (present) el.setAttribute("data-present", "1"); else el.removeAttribute("data-present");
    const esc = (e: KeyboardEvent) => { if (e.key === "Escape") setPresent(false); };
    window.addEventListener("keydown", esc);
    return () => { window.removeEventListener("keydown", esc); el.removeAttribute("data-present"); };
  }, [present]);
  useEffect(() => { const t = document.title; document.title = "Security briefing"; return () => { document.title = t; }; }, []);
  const load = async (view: string, base: string) => {
    const q = new URLSearchParams({ view, ...(base ? { base } : {}) });
    const r = await fetch(`/api/public/briefing/${encodeURIComponent(token ?? "")}?${q}`);
    if (!r.ok) throw new ApiError("not available", r.status);
    return (await r.json()) as BriefingData;
  };
  return (
    <div className="min-h-full">
      <div className="mx-auto w-full max-w-5xl px-4 sm:px-6 py-6 sm:py-10">
        <div className="flex justify-end gap-2 mb-2 no-print">
          <button type="button" onClick={toggle} className="size-9 grid place-items-center rounded-lg border border-line bg-surface hover:bg-surface2" aria-label={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}>{theme === "dark" ? <Sun size={15} /> : <Moon size={15} />}</button>
          <button type="button" onClick={() => setPresent((p) => !p)} className="h-9 px-3 rounded-lg border border-line bg-surface hover:bg-surface2 text-xs font-medium inline-flex items-center gap-1.5" aria-pressed={present}>{present ? <Minimize2 size={14} aria-hidden /> : <Maximize2 size={14} aria-hidden />}{present ? "Exit large type" : "Large type for a screen"}</button>
        </div>
        <main><BriefingScreen queryKey={["public-briefing", token]} load={load} /></main>
      </div>
    </div>
  );
}
