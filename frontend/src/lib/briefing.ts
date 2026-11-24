export type Detail = "exact" | "rounded" | "band";
export type Tier = "strong" | "moderate" | "needs work";

/** A percentage at the chosen detail: `v` is null when only the band is allowed to leave the server. */
export interface PV { v: number | null; band: Tier | null }
interface Counted { n: number | null; label: string }
interface Named { name: string; v: number | null; band: Tier | null }

export interface Sections {
  headline?: { posture: PV; maturity: { level: number | null; name: string; scale: number }; assessed: PV };
  domains?: { items: Named[] };
  trend?: { points: { ts: number; posture: number | null }[]; direction: "up" | "down" | "steady"; target: number | null; change: number | null; weeks: number };
  risk?: { reduction: PV; bands?: { band: "critical" | "high" | "medium" | "low"; n?: number; share: number | null }[]; grid?: { l: number; i: number; n?: number; level: number }[] };
  legal?: { met: PV; total: number | null; laws?: { name: string; status: "met" | "partial" | "gap"; coverage?: number }[] };
  frameworks?: { csf: Named[]; iso: Named[]; cis: PV };
  incidents?: { closed: Counted; open: Counted; on_time: PV; mean_hours: { v: number | null; band: Tier | null } };
  people?: { mfa: PV; click: PV; report: PV; training: PV };
  vulnerabilities?: { inventory: boolean; band: Tier | null; total: Counted; fixed: Counted | null; unit?: "count" | "percent"; levels?: { level: "high" | "medium" | "low"; v: number; share: number }[];
    nodes?: { name: string; high: number; medium: number; low: number }[]; top?: { id: string; level: "high" | "medium" | "low"; score: number | null; node: string; product: string }[] };
  resilience?: { tested: PV; backup: PV };
  vendors?: { reviewed: PV; clause: PV };
  delivery?: { done: PV; late: PV };
  assurance?: { state: "clear" | "attention" | "incident"; audit_intact: boolean; checks: PV; policies: PV; acknowledged: PV };
}
export interface Shaped { sections: Sections; details: Record<string, Detail>; views: Record<string, string>; asof?: number; organisation?: string | null }
export interface PointRef { id: number; label: string; ts: number }
export interface BriefingData {
  data: Shaped; base: Shaped | null; view_label: string; base_label: string | null;
  meta: Meta;
  points: PointRef[]; expires: number | null; generated?: number;
}
export type Layout = "report" | "scorecard" | "slides";
export interface Rag { strong: number; moderate: number }
export interface Attest { name: string; status: "in_place" | "in_progress" | "planned"; date: string; note: string }
export interface Meta {
  title: string; prepared_for: string; message: string; target: number | null; compare: boolean; layout: Layout; rag: Rag; components: string[];
  steps: { text: string; when: string }[]; attest: Attest[]; faq: { q: string; a: string }[]; contact: { name: string; email: string; note: string } | null; next_review: string;
}
export interface ViewOpt { id: string; label: string; about: string }
export interface Section { id: string; title: string; about: string; icon: string; views: ViewOpt[] }
export interface SectionCfg { on: boolean; detail: Detail; view: string }
export interface BriefingCfg {
  title: string; prepared_for: string; message: string; show_org: boolean; target: number | null;
  sections: Record<string, SectionCfg>; points: number[]; compare: boolean;
  layout: Layout; rag: Rag; components: Record<string, boolean>; steps: { text: string; when: string }[]; attest: Attest[]; faq: { q: string; a: string }[];
  contact: { name: string; email: string; note: string }; next_review: string;
}
export interface Page { id: number; name: string; audience: string; enabled: boolean; has_link: boolean; config: BriefingCfg; expires: number | null; created: number; updated: number; views: number; last_view: number | null; token?: string | null }
export interface Catalogue { layouts: { id: Layout; label: string; about: string }[]; components: { id: string; label: string; about: string }[]; sections: Section[]; details: { id: Detail; label: string; about: string }[]; presets: { id: string; label: string; about: string; config: BriefingCfg }[] }
export interface SavedPoint extends PointRef { by: string; used_by: number[]; posture: number; maturity: number }

export const DETAIL_NOTE: Record<Detail, string> = { exact: "", rounded: "Rounded to the nearest 5; counts as ranges", band: "Shown as a band only" };
export const TIER_LABEL: Record<Tier, string> = { strong: "Strong", moderate: "Moderate", "needs work": "Needs work" };

/** What a change means for the reader: more of a good thing, or less of a bad one, is better. */
export function change(now: PV | undefined, was: PV | undefined, lowerBetter = false): { pts: number | null; verdict: "better" | "worse" | "same" | "unknown"; moved?: [Tier, Tier] } {
  if (!now || !was) return { pts: null, verdict: "unknown" };
  if (now.v !== null && was.v !== null) {
    const pts = now.v - was.v;
    if (Math.abs(pts) < 1) return { pts: 0, verdict: "same" };
    return { pts, verdict: (pts > 0) !== lowerBetter ? "better" : "worse" };
  }
  if (now.band && was.band) {
    if (now.band === was.band) return { pts: null, verdict: "same" };
    const rank = { "needs work": 0, moderate: 1, strong: 2 } as const;
    return { pts: null, verdict: rank[now.band] > rank[was.band] ? "better" : "worse", moved: [was.band, now.band] };
  }
  return { pts: null, verdict: "unknown" };
}

export interface Delta { label: string; section: string; now: PV; was: PV; lower: boolean; c: ReturnType<typeof change> }

/** Every figure present in both moments, so a comparison can say in one place what moved most. */
export function deltas(a: Sections, b: Sections): Delta[] {
  const out: Delta[] = [];
  const add = (section: string, label: string, now?: PV, was?: PV, lower = false) => {
    if (!now || !was) return;
    const c = change(now, was, lower);
    if (c.verdict !== "unknown") out.push({ label, section, now, was, lower, c });
  };
  add("headline", "Overall posture", a.headline?.posture, b.headline?.posture);
  add("headline", "Controls assessed", a.headline?.assessed, b.headline?.assessed);
  for (const d of a.domains?.items ?? []) add("domains", d.name, d, b.domains?.items.find((x) => x.name === d.name));
  add("risk", "Share of risk removed", a.risk?.reduction, b.risk?.reduction);
  add("legal", "Laws met", a.legal?.met, b.legal?.met);
  for (const d of a.frameworks?.csf ?? []) add("frameworks", `NIST CSF: ${d.name}`, d, b.frameworks?.csf.find((x) => x.name === d.name));
  add("frameworks", "CIS Controls average", a.frameworks?.cis, b.frameworks?.cis);
  add("incidents", "CERT-In reports on time", a.incidents?.on_time, b.incidents?.on_time);
  const p = [["mfa", "Two-step sign-in", false], ["click", "Phishing test: clicked", true], ["report", "Phishing test: reported", false], ["training", "Training completed", false]] as const;
  for (const [k, l, lo] of p) add("people", l, a.people?.[k], b.people?.[k], lo);
  add("resilience", "Recovery plans tested", a.resilience?.tested, b.resilience?.tested);
  add("resilience", "Backups within target", a.resilience?.backup, b.resilience?.backup);
  add("vendors", "Suppliers reviewed", a.vendors?.reviewed, b.vendors?.reviewed);
  add("vendors", "Suppliers with breach clause", a.vendors?.clause, b.vendors?.clause);
  add("delivery", "Plan completed", a.delivery?.done, b.delivery?.done);
  add("delivery", "Plan overdue", a.delivery?.late, b.delivery?.late, true);
  add("assurance", "Self-checks passing", a.assurance?.checks, b.assurance?.checks);
  add("assurance", "Policies approved", a.assurance?.policies, b.assurance?.policies);
  add("assurance", "Policies acknowledged", a.assurance?.acknowledged, b.assurance?.acknowledged);
  return out;
}
