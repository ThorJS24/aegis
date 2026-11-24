import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, Copy, ExternalLink, Plus, RefreshCw, Save, Trash2, Undo2 } from "lucide-react";
import { type ReactNode, useEffect, useMemo, useState } from "react";
import { ask } from "../components/AskConfirm";
import { BriefingScreen } from "../components/BriefingView";
import { Badge, Button, Card, CardHeader, Empty, GroupLabel, Input, Label, Modal, PageHeader, Segmented, Select, Skeleton, Tabs, Textarea, Toggle, cx, useToast } from "../components/ui";
import { del, get, post, put } from "../lib/api";
import type { BriefingCfg, BriefingData, Catalogue, Detail, Page, SavedPoint } from "../lib/briefing";
import { dateOnly, dateTime } from "../lib/format";
import type { Me } from "../lib/types";

const useDebounced = <T,>(v: T, ms: number) => {
  const [x, setX] = useState(v);
  useEffect(() => { const t = setTimeout(() => setX(v), ms); return () => clearTimeout(t); }, [v, ms]);
  return x;
};

export default function Briefings({ me }: { me: Me }) {
  const [tab, setTab] = useState<"pages" | "points" | "compare">("pages");
  const pts = useQuery({ queryKey: ["briefing-points"], queryFn: () => get<{ points: SavedPoint[] }>("/api/briefings/points"), enabled: me.role === "admin" });
  if (me.role !== "admin") return <Empty title="Administrators only" hint="Public briefings decide what leaves the organisation, so only an administrator can build them." />;
  return (
    <div>
      <PageHeader title="Public briefings" sub="Build a page for one audience, such as the registrar, the board or a customer. You choose which sections appear and how precisely. Anything you leave off is never sent to the reader, not merely hidden." />
      <div className="mb-5"><Tabs value={tab} onChange={setTab} tabs={[{ id: "pages", label: "Pages" }, { id: "points", label: "Saved points", count: pts.data?.points.length }, { id: "compare", label: "Compare moments" }]} /></div>
      {tab === "pages" && <PagesTab points={pts.data?.points ?? []} goPoints={() => setTab("points")} />}
      {tab === "points" && <PointsTab points={pts.data?.points ?? []} />}
      {tab === "compare" && <CompareTab points={pts.data?.points ?? []} goPoints={() => setTab("points")} />}
    </div>
  );
}

/* ------------------------------------------------------------------ pages */
function PagesTab({ points, goPoints }: { points: SavedPoint[]; goPoints: () => void }) {
  const qc = useQueryClient();
  const toast = useToast();
  const cat = useQuery({ queryKey: ["briefing-cat"], queryFn: () => get<Catalogue>("/api/briefings/catalogue"), staleTime: Infinity });
  const pages = useQuery({ queryKey: ["briefings"], queryFn: () => get<{ pages: Page[] }>("/api/briefings") });
  const [sel, setSel] = useState<number | null>(null);
  const [making, setMaking] = useState(false);
  const list = pages.data?.pages ?? [];
  const page = list.find((p) => p.id === (sel ?? list[0]?.id));
  if (pages.isLoading || !cat.data) return <Skeleton className="h-96" />;
  return (
    <div className="space-y-5">
      <div className="flex flex-wrap gap-2 items-stretch">
        {list.map((p) => (
          <button type="button" key={p.id} onClick={() => setSel(p.id)} aria-current={p.id === page?.id}
            className={cx("min-w-44 text-left rounded-xl border px-3.5 py-2.5 transition-colors", p.id === page?.id ? "border-brand bg-brand/5" : "border-line bg-surface hover:bg-surface2")}>
            <div className="text-sm font-medium truncate">{p.name}</div>
            <div className="mt-1 flex items-center gap-2 text-xs text-muted"><Badge tone={p.enabled ? "low" : "neutral"}>{p.enabled ? "Live" : "Off"}</Badge><span>{p.views} view{p.views === 1 ? "" : "s"}</span></div>
          </button>
        ))}
        <Button icon={<Plus size={14} />} onClick={() => setMaking(true)} className="self-center">New page</Button>
      </div>
      {page ? <Builder key={page.id} page={page} cat={cat.data} points={points} goPoints={goPoints} onDeleted={() => setSel(null)} />
        : <Card className="p-8"><Empty title="No pages yet" hint="Start from an audience: the preset chooses sensible sections and detail, and you can change anything." action={<Button variant="primary" icon={<Plus size={14} />} onClick={() => setMaking(true)}>Create the first page</Button>} /></Card>}
      <NewPage open={making} onClose={() => setMaking(false)} cat={cat.data} onMade={(p) => { setMaking(false); setSel(p.id); qc.invalidateQueries({ queryKey: ["briefings"] }); toast("Page created. Switch it on when you are ready to share.", "ok"); }} />
    </div>
  );
}

function NewPage({ open, onClose, cat, onMade }: { open: boolean; onClose: () => void; cat: Catalogue; onMade: (p: Page) => void }) {
  const [name, setName] = useState("");
  const [aud, setAud] = useState("registrar");
  const m = useMutation({ mutationFn: () => post<Page>("/api/briefings", { name: name.trim(), audience: aud }), onSuccess: (p) => { setName(""); onMade(p); } });
  return (
    <Modal open={open} onClose={onClose} title="New briefing page" width={560}>
      <div className="space-y-4">
        <div><Label htmlFor="bp-name">Name</Label><Input id="bp-name" value={name} onChange={(e) => setName(e.target.value)} placeholder="For example: Registrar, December review" maxLength={60} autoFocus /></div>
        <div><GroupLabel>Start from</GroupLabel>
          <div className="grid gap-2">{cat.presets.map((p) => (
            <button type="button" key={p.id} onClick={() => setAud(p.id)} aria-pressed={aud === p.id} className={cx("text-left rounded-xl border px-3.5 py-2.5", aud === p.id ? "border-brand bg-brand/5" : "border-line hover:bg-surface2")}>
              <div className="text-sm font-medium">{p.label}</div><div className="text-xs text-muted mt-0.5">{p.about}</div></button>))}</div></div>
        <div className="flex justify-end gap-2"><Button variant="ghost" onClick={onClose}>Cancel</Button><Button variant="primary" loading={m.isPending} disabled={!name.trim()} onClick={() => m.mutate()}>Create page</Button></div>
      </div>
    </Modal>
  );
}

function Builder({ page, cat, points, goPoints, onDeleted }: { page: Page; cat: Catalogue; points: SavedPoint[]; goPoints: () => void; onDeleted: () => void }) {
  const qc = useQueryClient();
  const toast = useToast();
  const [name, setName] = useState(page.name);
  const [cfg, setCfg] = useState<BriefingCfg>(page.config);
  const [link, setLink] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const dirty = useMemo(() => name !== page.name || JSON.stringify(cfg) !== JSON.stringify(page.config), [name, cfg, page]);
  const live = useDebounced(cfg, 350);
  const refresh = () => qc.invalidateQueries({ queryKey: ["briefings"] });
  const got = (r: Page) => { if (r.token) setLink(`${window.location.origin}/b/${r.token}`); refresh(); };
  const save = useMutation({ mutationFn: () => put<Page>(`/api/briefings/${page.id}`, { name, config: cfg }), onSuccess: () => { refresh(); toast("Saved. The link now shows this version.", "ok"); } });
  const patch = useMutation({ mutationFn: (b: object) => put<Page>(`/api/briefings/${page.id}`, b), onSuccess: got });
  const rotate = useMutation({ mutationFn: () => post<Page>(`/api/briefings/${page.id}/rotate`), onSuccess: (r) => { got(r); toast("New link made. The old one no longer works.", "ok"); } });
  const remove = useMutation({ mutationFn: () => del(`/api/briefings/${page.id}`), onSuccess: () => { refresh(); onDeleted(); } });
  const set = (k: keyof BriefingCfg, v: unknown) => setCfg((c) => ({ ...c, [k]: v }));
  const sec = (id: string, p: Partial<{ on: boolean; detail: Detail; view: string }>) => setCfg((c) => ({ ...c, sections: { ...c.sections, [id]: { ...c.sections[id], ...p } } }));
  const copy = () => { navigator.clipboard?.writeText(link ?? "").then(() => { setCopied(true); setTimeout(() => setCopied(false), 2000); }); };
  const onCount = Object.values(cfg.sections).filter((s) => s.on).length;
  const expDays = page.expires ? Math.max(1, Math.round((page.expires - Date.now() / 1000) / 86400)) : 0;

  return (
    <div className="grid lg:grid-cols-[23rem_minmax(0,1fr)] gap-6 items-start">
      <div className="space-y-4">
        <Card>
          <CardHeader title="Sharing" sub="Anyone with the link sees this page. No sign-in." action={<Badge tone={page.enabled ? "low" : "neutral"}>{page.enabled ? "Live" : "Off"}</Badge>} />
          <div className="px-5 pb-5 space-y-4">
            <label className="flex items-center justify-between gap-4 text-sm"><span><span className="font-medium">Page is live</span><span className="block text-xs text-muted mt-0.5">When off, the link says not found.</span></span>
              <Toggle checked={page.enabled} onChange={(v) => patch.mutate({ enabled: v })} label="Page is live" /></label>
            {link && (
              <div className="rounded-xl border border-brand/40 bg-brand/5 p-3 space-y-2" role="status">
                <div className="text-xs font-medium">Your secret link. It is shown once; copy it now.</div>
                <code className="block font-mono text-xs break-all">{link}</code>
                <div className="flex gap-2"><Button size="sm" icon={copied ? <Check size={13} /> : <Copy size={13} />} onClick={copy}>{copied ? "Copied" : "Copy link"}</Button><a href={link} target="_blank" rel="noreferrer"><Button size="sm" variant="ghost" icon={<ExternalLink size={13} />}>Open</Button></a></div>
              </div>
            )}
            <div className="grid grid-cols-[1fr_auto] gap-3 items-end">
              <div><Label htmlFor="bp-exp" hint={page.expires ? `ends ${dateOnly(page.expires)}` : undefined}>Link expires</Label>
                <Select id="bp-exp" value={String(expDays > 90 ? 365 : expDays > 30 ? 90 : expDays > 7 ? 30 : expDays > 0 ? 7 : 0)} onChange={(e) => patch.mutate({ expires_in_days: Number(e.target.value) })}>
                  <option value="0">Never</option><option value="7">In 7 days</option><option value="30">In 30 days</option><option value="90">In 90 days</option><option value="365">In a year</option></Select></div>
              <Button size="sm" icon={<RefreshCw size={13} />} loading={rotate.isPending} onClick={async () => { if (await ask("Make a new link? The current one stops working immediately.", { action: "Replace the link" })) rotate.mutate(); }}>{page.has_link ? "New link" : "Make link"}</Button>
            </div>
            <p className="text-xs text-muted">{page.views} view{page.views === 1 ? "" : "s"}{page.last_view ? `, last ${dateTime(page.last_view)}` : ""}. Opening the page is written to the page's view count only; nothing about the reader is stored.</p>
          </div>
        </Card>

        <Card>
          <CardHeader title="Page text" />
          <div className="px-5 pb-5 space-y-3">
            <div><Label htmlFor="bp-n">Name (only you see this)</Label><Input id="bp-n" value={name} maxLength={60} onChange={(e) => setName(e.target.value)} /></div>
            <div><Label htmlFor="bp-t">Title</Label><Input id="bp-t" value={cfg.title} maxLength={80} onChange={(e) => set("title", e.target.value)} /></div>
            <div><Label htmlFor="bp-p">Prepared for</Label><Input id="bp-p" value={cfg.prepared_for} maxLength={80} placeholder="Optional" onChange={(e) => set("prepared_for", e.target.value)} /></div>
            <div><Label htmlFor="bp-m" hint={`${cfg.message.length} of 600`}>Opening statement</Label><Textarea id="bp-m" value={cfg.message} maxLength={600} placeholder="Optional. Two or three sentences in your own words: what this shows and what you want the reader to take from it." onChange={(e) => set("message", e.target.value)} /></div>
            <label className="flex items-center justify-between gap-4 text-sm"><span className="font-medium">Show the organisation's name</span><Toggle checked={cfg.show_org} onChange={(v) => set("show_org", v)} label="Show the organisation name" /></label>
            <div><Label htmlFor="bp-tg" hint="draws a line on the progress chart">Target posture</Label><Input id="bp-tg" type="number" min={1} max={100} className="!w-28" value={cfg.target ?? ""} placeholder="None" onChange={(e) => set("target", e.target.value === "" ? null : Math.max(1, Math.min(100, Number(e.target.value))))} /></div>
          </div>
        </Card>

        <Card>
          <CardHeader title="What appears" sub={`${onCount} of ${cat.sections.length} sections on. For each, choose how precise it is.`} />
          <div className="px-5 pb-2">
            <div className="text-xs text-muted mb-2">Start from an audience (changes the draft; nothing is shared until you save)</div>
            <div className="flex flex-wrap gap-1.5 mb-3">{cat.presets.map((p) => <button type="button" key={p.id} title={p.about} className="h-7 px-2.5 rounded-lg border border-line text-xs hover:bg-surface2" onClick={() => setCfg((c) => ({ ...p.config, points: c.points, message: c.message, steps: c.steps, attest: c.attest, faq: c.faq, contact: c.contact, next_review: c.next_review, rag: c.rag }))}>{p.label}</button>)}</div>
          </div>
          <ul className="divide-y divide-line border-t border-line">
            {cat.sections.map((s) => { const c = cfg.sections[s.id]; return (
              <li key={s.id} className="px-5 py-3">
                <div className="flex items-start gap-3"><div className="flex-1 min-w-0"><div className="text-sm font-medium">{s.title}</div><div className="text-xs text-muted mt-0.5">{s.about}</div></div><Toggle checked={c.on} onChange={(v) => sec(s.id, { on: v })} label={`Show ${s.title}`} /></div>
                {c.on && (
                  <div className="mt-2.5 space-y-2">
                    <Segmented size="sm" fill value={c.detail} onChange={(v) => sec(s.id, { detail: v })} options={cat.details.map((d) => ({ value: d.id, label: d.label, title: d.about }))} />
                    {s.views.length > 1 && (
                      <fieldset className="flex flex-wrap gap-1.5 min-w-0 border-0 p-0 m-0"><legend className="sr-only">{`How to draw ${s.title}`}</legend>
                        {s.views.map((v) => (
                          <button type="button" key={v.id} aria-pressed={c.view === v.id} title={v.about} onClick={() => sec(s.id, { view: v.id })}
                            className={cx("h-7 px-2.5 rounded-lg border text-xs", c.view === v.id ? "border-brand bg-brand/10 text-brand font-medium" : "border-line text-muted hover:text-ink hover:bg-surface2")}>{v.label}</button>
                        ))}
                      </fieldset>
                    )}
                  </div>
                )}
              </li>); })}
          </ul>
        </Card>

        <Card>
          <CardHeader title="Layout" sub="How the whole page is arranged." />
          <div className="px-5 pb-5 space-y-3">
            <fieldset className="grid gap-2 min-w-0 border-0 p-0 m-0"><legend className="sr-only">Page layout</legend>
              {cat.layouts.map((l) => (
                <button type="button" key={l.id} aria-pressed={cfg.layout === l.id} onClick={() => set("layout", l.id)}
                  className={cx("text-left rounded-xl border px-3.5 py-2.5", cfg.layout === l.id ? "border-brand bg-brand/5" : "border-line hover:bg-surface2")}>
                  <div className="flex items-center gap-3"><LayoutGlyph id={l.id} /><div><div className="text-sm font-medium">{l.label}</div><div className="text-xs text-muted mt-0.5">{l.about}</div></div></div>
                </button>
              ))}
            </fieldset>
            <div>
              <GroupLabel hint="what counts as green, amber and red on every figure">Status thresholds</GroupLabel>
              <div className="flex flex-wrap items-end gap-3">
                <label className="text-xs text-muted">Strong from<Input type="number" min={30} max={95} className="mt-1 block !w-24" value={cfg.rag.strong} onChange={(e) => set("rag", { ...cfg.rag, strong: Number(e.target.value) || 70 })} /></label>
                <label className="text-xs text-muted">Moderate from<Input type="number" min={5} max={90} className="mt-1 block !w-24" value={cfg.rag.moderate} onChange={(e) => set("rag", { ...cfg.rag, moderate: Number(e.target.value) || 40 })} /></label>
                <span className="text-xs text-muted pb-2">Below that is needs work. A status only means something against a threshold the reader can see, so the page states them.</span>
              </div>
            </div>
          </div>
        </Card>

        <Card>
          <CardHeader title="Extra parts" sub="Written parts a reader expects beside the figures. Each is optional." />
          <ul className="divide-y divide-line border-t border-line">
            {cat.components.map((c) => (
              <li key={c.id} className="px-5 py-3">
                <div className="flex items-start gap-3"><div className="flex-1 min-w-0"><div className="text-sm font-medium">{c.label}</div><div className="text-xs text-muted mt-0.5">{c.about}</div></div><Toggle checked={!!cfg.components[c.id]} onChange={(v) => set("components", { ...cfg.components, [c.id]: v })} label={`Show ${c.label}`} /></div>
                {cfg.components[c.id] && c.id === "steps" && <Rows rows={cfg.steps} max={8} blank={{ text: "", when: "" }} onChange={(r) => set("steps", r)} addLabel="Add a step"
                  render={(r, up) => <><Input aria-label="What" placeholder="Approve the recovery-test budget" value={r.text} maxLength={200} onChange={(e) => up({ text: e.target.value })} /><Input aria-label="When" className="!w-28" placeholder="By March" value={r.when} maxLength={40} onChange={(e) => up({ when: e.target.value })} /></>} />}
                {cfg.components[c.id] && c.id === "attest" && <Rows rows={cfg.attest} max={10} blank={{ name: "", status: "in_progress", date: "", note: "" }} onChange={(r) => set("attest", r)} addLabel="Add a standard or audit"
                  render={(r, up) => <div className="grid grid-cols-[1fr_auto] gap-2 w-full"><Input aria-label="Name" placeholder="ISO/IEC 27001:2022" value={r.name} maxLength={80} onChange={(e) => up({ name: e.target.value })} />
                    <Select aria-label="Status" className="!w-32" value={r.status} onChange={(e) => up({ status: e.target.value as typeof r.status })}><option value="in_place">In place</option><option value="in_progress">In progress</option><option value="planned">Planned</option></Select>
                    <Input aria-label="Date" placeholder="Certified to Nov 2027" value={r.date} maxLength={30} onChange={(e) => up({ date: e.target.value })} /><Input aria-label="Note" className="!w-44" placeholder="Optional note" value={r.note} maxLength={120} onChange={(e) => up({ note: e.target.value })} /></div>} />}
                {cfg.components[c.id] && c.id === "faq" && <Rows rows={cfg.faq} max={6} blank={{ q: "", a: "" }} onChange={(r) => set("faq", r)} addLabel="Add a question"
                  render={(r, up) => <div className="w-full space-y-1.5"><Input aria-label="Question" placeholder="Where is our data kept?" value={r.q} maxLength={140} onChange={(e) => up({ q: e.target.value })} /><Textarea aria-label="Answer" className="!min-h-16" placeholder="Your answer" value={r.a} maxLength={500} onChange={(e) => up({ a: e.target.value })} /></div>} />}
                {cfg.components[c.id] && c.id === "contact" && (
                  <div className="mt-3 grid sm:grid-cols-2 gap-2">
                    <div><Label htmlFor="ct-n">Name or role</Label><Input id="ct-n" placeholder="Information security officer" maxLength={80} value={cfg.contact.name} onChange={(e) => set("contact", { ...cfg.contact, name: e.target.value })} /></div>
                    <div><Label htmlFor="ct-e" hint="public to anyone with the link">E-mail</Label><Input id="ct-e" type="email" placeholder="security@college.example" maxLength={190} value={cfg.contact.email} onChange={(e) => set("contact", { ...cfg.contact, email: e.target.value })} /></div>
                    <div className="sm:col-span-2"><Label htmlFor="ct-o">Note</Label><Input id="ct-o" placeholder="Ask here for the audit summary or to arrange a walk-through" maxLength={160} value={cfg.contact.note} onChange={(e) => set("contact", { ...cfg.contact, note: e.target.value })} /></div>
                    <div><Label htmlFor="ct-r">Next review</Label><Input id="ct-r" placeholder="March 2027" maxLength={30} value={cfg.next_review} onChange={(e) => set("next_review", e.target.value)} /></div>
                  </div>
                )}
              </li>
            ))}
          </ul>
        </Card>

        <Card>
          <CardHeader title="Comparison" sub="Let the reader set today against an earlier moment you saved." />
          <div className="px-5 pb-5 space-y-3">
            <label className="flex items-center justify-between gap-4 text-sm"><span className="font-medium">Readers can compare</span><Toggle checked={cfg.compare} onChange={(v) => set("compare", v)} label="Readers can compare" /></label>
            {cfg.compare && (points.length === 0 ? <p className="text-xs text-muted">No saved points yet. <button type="button" className="text-brand hover:underline" onClick={goPoints}>Save today's figures</button> to give readers something to compare with.</p> : (
              <ul className="space-y-1.5">{points.map((p) => (
                <li key={p.id}><label className="flex items-center gap-3 text-sm rounded-lg border border-line px-3 py-2 cursor-pointer hover:bg-surface2">
                  <input type="checkbox" className="size-4 accent-[var(--brand)]" checked={cfg.points.includes(p.id)} onChange={(e) => set("points", e.target.checked ? [...cfg.points, p.id] : cfg.points.filter((x) => x !== p.id))} />
                  <span className="flex-1 min-w-0 truncate">{p.label}</span><span className="text-xs text-muted">{dateOnly(p.ts)}</span></label></li>))}</ul>
            ))}
            <p className="text-xs text-muted">A saved point is shown at the same detail as everything else on the page.</p>
          </div>
        </Card>

        <div className="flex flex-wrap items-center gap-2 sticky bottom-3 z-10 rounded-xl border border-line bg-surface p-3 shadow-sm">
          <Button variant="primary" icon={<Save size={14} />} loading={save.isPending} disabled={!dirty} onClick={() => save.mutate()}>Save changes</Button>
          <Button variant="ghost" icon={<Undo2 size={14} />} disabled={!dirty} onClick={() => { setName(page.name); setCfg(page.config); }}>Discard</Button>
          <span className="text-xs text-muted">{dirty ? "Unsaved. The preview shows your draft; the link still shows the saved version." : "Saved."}</span>
          <Button variant="ghost" size="sm" className="ml-auto" icon={<Trash2 size={13} />} onClick={async () => { if (await ask(`Delete "${page.name}"? Its link stops working.`, { action: "Delete page" })) remove.mutate(); }}>Delete</Button>
        </div>
      </div>

      <div className="min-w-0 lg:sticky lg:top-4 lg:max-h-[calc(100vh-2rem)] lg:overflow-y-auto rounded-2xl">
        <div className="rounded-2xl border border-line bg-surface2/60 p-3 sm:p-4">
          <div className="flex flex-wrap items-center justify-between gap-2 mb-3 px-1"><div className="text-sm font-semibold">Preview</div><div className="text-xs text-muted">Exactly what the link would send for this draft.</div></div>
          <div className="rounded-xl bg-bg border border-line p-4 sm:p-6">
            <BriefingScreen queryKey={["briefing-preview", page.id, JSON.stringify(live)]} mode="admin"
              load={(view, base) => post<BriefingData>("/api/briefings/preview", { config: live, view, base: base || null })}
              noPoints={cfg.compare ? <span className="text-xs text-muted pb-2">Tick a saved point under Comparison to preview comparing.</span> : undefined} />
          </div>
        </div>
      </div>
    </div>
  );
}

/* ----------------------------------------------------------- saved points */
function PointsTab({ points }: { points: SavedPoint[] }) {
  const qc = useQueryClient();
  const toast = useToast();
  const [label, setLabel] = useState("");
  const refresh = () => { qc.invalidateQueries({ queryKey: ["briefing-points"] }); qc.invalidateQueries({ queryKey: ["briefings"] }); };
  const add = useMutation({ mutationFn: () => post("/api/briefings/points", { label: label.trim() }), onSuccess: () => { setLabel(""); refresh(); toast("Saved. Today's figures are now a point you can compare with.", "ok"); } });
  const rm = useMutation({ mutationFn: (id: number) => del(`/api/briefings/points/${id}`), onSuccess: refresh });
  return (
    <div className="grid lg:grid-cols-[minmax(0,1fr)_22rem] gap-6 items-start">
      <Card>
        <CardHeader title="Saved points" sub="A frozen copy of every figure at one moment. Name it for what it marks, such as “Before the audit”." />
        {points.length === 0 ? <div className="px-5 pb-6"><Empty title="Nothing saved yet" hint="Save a point before you start a round of improvements, then compare later to show the difference." /></div> : (
          <ul className="divide-y divide-line border-t border-line">{points.map((p) => (
            <li key={p.id} className="px-5 py-3 flex items-center gap-4"><div className="flex-1 min-w-0"><div className="text-sm font-medium truncate">{p.label}</div><div className="text-xs text-muted">{dateTime(p.ts)} by {p.by}{p.used_by.length ? ` · offered on ${p.used_by.length} page${p.used_by.length === 1 ? "" : "s"}` : ""}</div></div>
              <div className="text-right"><div className="text-sm font-semibold num">{p.posture}</div><div className="text-xs text-muted">posture</div></div>
              <Button size="sm" variant="ghost" aria-label={`Delete ${p.label}`} icon={<Trash2 size={13} />} onClick={async () => { if (await ask(`Delete the saved point "${p.label}"? Pages stop offering it.`, { action: "Delete point" })) rm.mutate(p.id); }} /></li>))}</ul>
        )}
      </Card>
      <Card>
        <CardHeader title="Save today's figures" />
        <form className="px-5 pb-5 space-y-3" onSubmit={(e) => { e.preventDefault(); if (label.trim()) add.mutate(); }}>
          <div><Label htmlFor="pt-l">Name</Label><Input id="pt-l" value={label} maxLength={60} placeholder="Before the 2026 audit" onChange={(e) => setLabel(e.target.value)} /></div>
          <Button type="submit" variant="primary" icon={<Plus size={14} />} loading={add.isPending} disabled={!label.trim()}>Save point</Button>
          <p className="text-xs text-muted">Figures only: no names, incidents or evidence are stored in a point.</p>
        </form>
      </Card>
    </div>
  );
}

/* ---------------------------------------------------------------- compare */
function CompareTab({ points, goPoints }: { points: SavedPoint[]; goPoints: () => void }) {
  if (points.length === 0) return <Card className="p-8"><Empty title="Save a point first" hint="Comparison needs two moments: today and one you saved earlier." action={<Button variant="primary" onClick={goPoints}>Save a point</Button>} /></Card>;
  return (
    <div>
      <p className="text-sm text-muted mb-4 max-w-3xl">Everything at exact detail, for your own use. This is not what a page shows: pages apply their own choices to both moments.</p>
      <BriefingScreen mode="admin" queryKey={["briefing-compare"]} initialBase={String(points[points.length - 1].id)}
        load={(view, base) => get<BriefingData>(`/api/briefings/compare?a=${encodeURIComponent(view)}${base ? `&b=${encodeURIComponent(base)}` : ""}`)} />
    </div>
  );
}

function LayoutGlyph({ id }: { id: string }) {
  const box = "w-12 h-9 rounded border border-line bg-surface2 shrink-0 p-1 grid gap-0.5";
  if (id === "scorecard") return <span className={cx(box, "grid-cols-2")} aria-hidden><i className="col-span-2 bg-line rounded-sm" /><i className="bg-line rounded-sm" /><i className="bg-line rounded-sm" /></span>;
  if (id === "slides") return <span className={cx(box, "grid-rows-[1fr_4px]")} aria-hidden><i className="bg-line rounded-sm" /><i className="flex justify-center gap-0.5"><b className="w-3 h-1 rounded-full bg-brand" /><b className="w-1 h-1 rounded-full bg-line" /><b className="w-1 h-1 rounded-full bg-line" /></i></span>;
  return <span className={cx(box, "grid-rows-3")} aria-hidden><i className="bg-line rounded-sm" /><i className="bg-line rounded-sm" /><i className="bg-line rounded-sm" /></span>;
}

/** A list the person writes: each row has the fields it needs and a remove button, and there is one button to add another. */
function Rows<T extends object>({ rows, blank, max, onChange, render, addLabel }: { rows: T[]; blank: T; max: number; onChange: (r: T[]) => void; render: (row: T, update: (p: Partial<T>) => void) => ReactNode; addLabel: string }) {
  return (
    <div className="mt-3 space-y-2">
      {rows.map((r, i) => (
        // biome-ignore lint/suspicious/noArrayIndexKey: rows are edited in place and have no id of their own
        <div key={i} className="flex items-start gap-2"><div className="flex-1 min-w-0 flex flex-wrap gap-2">{render(r, (p) => onChange(rows.map((x, j) => (j === i ? { ...x, ...p } : x))))}</div>
          <Button size="sm" variant="ghost" aria-label="Remove this row" icon={<Trash2 size={13} />} onClick={() => onChange(rows.filter((_, j) => j !== i))} /></div>
      ))}
      {rows.length < max && <Button size="sm" icon={<Plus size={13} />} onClick={() => onChange([...rows, blank])}>{addLabel}</Button>}
    </div>
  );
}
