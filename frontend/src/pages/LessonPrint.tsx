import { Printer } from "lucide-react";
import { useEffect } from "react";
import { useSearchParams } from "react-router";
import { Stage } from "../components/LessonPlayer";
import { Button } from "../components/ui";
import { LESSONS } from "../lib/lessons";

/** A printable handout: every step of one lesson (or all of them) as still pictures with the words beside them. Use the browser's print dialog to save it as a PDF. */
export default function LessonPrint() {
  const [sp] = useSearchParams();
  const id = sp.get("lesson");
  const lessons = id && id !== "all" ? LESSONS.filter((l) => l.id === id) : LESSONS;
  useEffect(() => { document.title = `${lessons.length === 1 ? lessons[0].title : "Attack lessons"} · Aegis handout`; }, [lessons]);
  useEffect(() => { if (sp.get("print") === "1") { const t = window.setTimeout(() => window.print(), 600); return () => window.clearTimeout(t); } }, [sp]);
  return (
    <div className="space-y-10 max-w-4xl">
      <div className="no-print flex flex-wrap items-center gap-3">
        <Button variant="primary" icon={<Printer size={14} />} onClick={() => window.print()}>Print or save as PDF</Button>
        <span className="text-xs text-muted">In the print dialog choose "Save as PDF". Backgrounds are off by default, which is what you want on paper.</span>
      </div>
      {lessons.map((l) => (
        <article key={l.id} className="space-y-5" style={{ breakAfter: "page" }}>
          {/* a div, not a <header>: the app's print rules hide every <header> (its top bar) */}
          <div>
            <h1 className="text-2xl font-semibold tracking-tight">{l.title}</h1>
            <p className="text-sm mt-1">{l.tagline} <span className="text-muted">({l.mitre})</span></p>
          </div>
          <section style={{ breakInside: "avoid" }}>
            <h2 className="text-sm font-semibold">Why it happens</h2>
            <p className="text-sm mt-1 font-medium">{l.cause.headline}</p>
            <ul className="list-disc pl-5 mt-1 text-sm space-y-1">{l.cause.points.map((p) => <li key={p}>{p}</li>)}</ul>
          </section>
          {[{ name: "Without defences", phases: l.phases }, { name: "With defences", phases: l.defended.phases }].map((set) => (
            <section key={set.name} className="space-y-4">
              <h2 className="text-sm font-semibold border-b border-line pb-1">{set.name}{set.name === "With defences" && <span className="font-normal text-muted"> · {l.defended.headline}</span>}</h2>
              {set.phases.map((p, i) => (
                <div key={p.title} className="handout-step grid grid-cols-1 sm:grid-cols-[minmax(0,1.3fr)_minmax(0,1fr)] gap-5 items-start" style={{ breakInside: "avoid" }}>
                  <div className="rounded-lg border border-line p-2"><Stage nodes={l.nodes} phase={p} defended={set.name === "With defences"} still /></div>
                  <div>
                    <div className="text-xs text-muted num">Step {i + 1} of {set.phases.length}</div>
                    <div className="text-sm font-semibold mt-0.5">{p.title}</div>
                    <p className="text-sm mt-1 leading-relaxed">{p.text}</p>
                    {p.aegis && <p className="text-xs mt-2 border-l-2 border-brand pl-2"><span className="font-medium">Aegis alert, {p.aegis.sev}: {p.aegis.rule}. </span>{p.aegis.text}</p>}
                  </div>
                </div>
              ))}
            </section>
          ))}
          <section style={{ breakInside: "avoid" }}>
            <h2 className="text-sm font-semibold">What stops it</h2>
            <ul className="mt-1 text-sm space-y-1">{l.controls.map((c) => <li key={c.text}><span className="font-medium capitalize">{c.kind}: </span>{c.text}</li>)}</ul>
            {l.legal && <p className="text-xs mt-3"><span className="font-medium">Legal: </span>{l.legal} Educational, not legal advice.</p>}
          </section>
        </article>
      ))}
    </div>
  );
}
