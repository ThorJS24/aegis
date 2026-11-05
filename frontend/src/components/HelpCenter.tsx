import { useState } from "react";
import { useNavigate } from "react-router";
import { Button, Input, Kbd, Modal, Tabs } from "./ui";
import { GLOSSARY, GO, TOUR } from "../lib/prefs";

type Tab = "shortcuts" | "glossary" | "tour";

/** Shortcuts, plain-language glossary and a short tour, opened from the header or with ?. */
export function HelpCenter({ open, onClose, start = "shortcuts" }: { open: boolean; onClose: () => void; start?: Tab }) {
  const [tab, setTab] = useState<Tab>(start);
  const [q, setQ] = useState("");
  const [step, setStep] = useState(0);
  const nav = useNavigate();
  const terms = GLOSSARY.filter(([t, d]) => !q || `${t} ${d}`.toLowerCase().includes(q.toLowerCase()));
  const s = TOUR[step];
  return (
    <Modal open={open} onClose={onClose} title="Help" width={640}>
      <div className="space-y-4">
        <Tabs value={tab} onChange={setTab} tabs={[{ id: "shortcuts", label: "Shortcuts" }, { id: "glossary", label: "Glossary" }, { id: "tour", label: "Quick tour" }]} />
        {tab === "shortcuts" && (
          <div className="space-y-4">
            <ul className="grid sm:grid-cols-2 gap-x-6 gap-y-1.5 text-sm">
              <li className="flex justify-between gap-3"><span>Search and jump anywhere</span><span className="flex gap-1"><Kbd>Ctrl</Kbd><Kbd>K</Kbd></span></li>
              <li className="flex justify-between gap-3"><span>Show this help</span><Kbd>?</Kbd></li>
              <li className="flex justify-between gap-3"><span>Presentation mode (larger text)</span><span className="flex gap-1"><Kbd>Alt</Kbd><Kbd>P</Kbd></span></li>
              {Object.entries(GO).map(([k, [, label]]) => <li key={k} className="flex justify-between gap-3"><span>Go to {label}</span><span className="flex gap-1"><Kbd>g</Kbd><Kbd>{k}</Kbd></span></li>)}
            </ul>
            <p className="text-xs text-muted">Press <Kbd>g</Kbd> then the letter. Shortcuts are switched off while you are typing in a field.</p>
          </div>
        )}
        {tab === "glossary" && (
          <div>
            <Input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search terms" aria-label="Search the glossary" className="mb-3" autoFocus />
            <dl className="max-h-80 overflow-y-auto space-y-3 pr-1" tabIndex={0} aria-label="Glossary">
              {terms.map(([t, d]) => <div key={t}><dt className="text-sm font-semibold">{t}</dt><dd className="text-sm text-muted">{d}</dd></div>)}
              {terms.length === 0 && <p className="text-sm text-muted">No term matches.</p>}
            </dl>
          </div>
        )}
        {tab === "tour" && (
          <div className="space-y-4">
            <div className="text-xs text-muted num">Step {step + 1} of {TOUR.length}</div>
            <div><h3 className="text-lg font-semibold">{s.title}</h3><p className="text-sm text-muted mt-1.5 leading-relaxed">{s.text}</p></div>
            <div className="flex justify-between">
              <Button variant="ghost" disabled={step === 0} onClick={() => setStep(step - 1)}>Back</Button>
              <div className="flex gap-2">
                <Button onClick={() => { onClose(); nav("/learn"); }}>Interactive walkthrough</Button>
                <Button onClick={() => { onClose(); nav(s.to); }}>Take me there</Button>
                {step < TOUR.length - 1 ? <Button variant="primary" onClick={() => setStep(step + 1)}>Next</Button> : <Button variant="primary" onClick={onClose}>Finish</Button>}
              </div>
            </div>
          </div>
        )}
      </div>
    </Modal>
  );
}
