import { ArrowLeft, Moon, Sun } from "lucide-react";
import { useEffect } from "react";
import { Link, NavLink, useParams } from "react-router";
import { Wordmark } from "../components/Brand";
import { MalwarePanel } from "../components/MalwarePanel";
import { PhishingPanel } from "../components/PhishingPanel";
import { SqliPanel } from "../components/SqliPanel";
import { cx } from "../components/ui";
import { useTheme } from "../lib/state";
import type { Me } from "../lib/types";

const LABS = [
  { id: "sqli", label: "SQL injection", blurb: "Play the attacker in a browser or a terminal, watch the victim's server and database on the other side, edit the records yourself, and switch defences on and off." },
  { id: "phishing", label: "Phishing", blurb: "See what the person receives and lands on, what the attacker ends up with, and try each kind on the people in this organisation, from the menus or from a terminal." },
  { id: "malware", label: "Malware family", blurb: "Run a malware family against a machine and follow what it does, what the SIEM sees and what stops it." },
];

/** A lab on a page of its own, for a second tab or a second screen: the same lab as in the SIEM, full width, with nothing else around it. */
export default function LabPage({ me }: { me: Me }) {
  const { kind } = useParams();
  const { theme, toggle } = useTheme();
  const lab = LABS.find((l) => l.id === kind);
  const canAct = me.role !== "viewer";
  useEffect(() => { const t = document.title; document.title = `${lab?.label ?? "Attack lab"} · Aegis lab`; return () => { document.title = t; }; }, [lab]);
  return (
    <div className="min-h-full bg-bg">
      <header className="sticky top-0 z-20 border-b border-line bg-surface/95 backdrop-blur">
        <div className="mx-auto max-w-[1760px] px-4 sm:px-8 h-14 flex items-center gap-4">
          <Link to="/" className="shrink-0" aria-label="Aegis home"><Wordmark /></Link>
          <span className="text-xs text-muted hidden sm:block">Attack lab</span>
          <nav aria-label="Labs" className="flex gap-1 overflow-x-auto">
            {LABS.map((l) => (
              <NavLink key={l.id} to={`/lab/${l.id}`} className={({ isActive }) => cx("h-8 px-3 grid place-items-center rounded-lg text-sm whitespace-nowrap", isActive ? "bg-surface2 font-medium text-ink" : "text-muted hover:text-ink")}>{l.label}</NavLink>
            ))}
          </nav>
          <div className="ml-auto flex items-center gap-2">
            <Link to="/siem" className="hidden sm:inline-flex items-center gap-1.5 h-8 px-3 rounded-lg border border-line text-xs font-medium hover:bg-surface2"><ArrowLeft size={13} aria-hidden />Back to the SIEM</Link>
            <button type="button" onClick={toggle} className="size-8 grid place-items-center rounded-lg border border-line hover:bg-surface2" aria-label={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}>{theme === "dark" ? <Sun size={14} /> : <Moon size={14} />}</button>
          </div>
        </div>
      </header>
      <main className="mx-auto max-w-[1760px] px-4 sm:px-8 py-6">
        {!lab ? (
          <div className="card p-8 text-center"><h1 className="text-lg font-semibold">No such lab</h1><p className="text-sm text-muted mt-1">Choose one above.</p></div>
        ) : (
          <>
            <h1 className="sr-only">{lab.label} lab</h1>
            <p className="text-sm text-muted max-w-3xl mb-5">{lab.blurb} Everything it creates in the SIEM is labelled Simulated.</p>
            {lab.id === "sqli" && <SqliPanel canAct={canAct} standalone />}
            {lab.id === "phishing" && <PhishingPanel canAct={canAct} standalone />}
            {lab.id === "malware" && <MalwarePanel canAct={canAct} />}
          </>
        )}
      </main>
    </div>
  );
}
