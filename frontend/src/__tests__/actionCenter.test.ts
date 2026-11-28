import { describe, expect, it } from "vitest";
import { actionRecommendations } from "../lib/actionCenter";
import type { Overview } from "../lib/types";

const overview: Overview = {
  org: null, posture: 45, maturity: { level: 3, name: "Defined" }, domains: [], assessed: 2, controls_total: 4, capped: 1, stale: 0, residual_index: 50, live_index: 50,
  risk_counts: { critical: 0, high: 1, medium: 0, low: 0 }, risks_total: 1,
  top_risks: [{ id: "r1", domain: "access", title: "Weak access control", desc: "", L: 4, I: 4, inherent: 16, effectiveness: 0, residual: 16, live: 16, bump: 0, observed: 2, band: "high", inherent_band: "high", status: "open", owner: "Asha", note: "", controls: ["ACC-01"], laws: [], attack: "" }],
  compliance: { met: 1, partial: 0, gap: 2 }, compliance_total: 3, roadmap_preview: [{ control_id: "ACC-01", title: "Enable MFA", domain: "access", type: "technical", current: 0, target: 4, effort: 1, guide: "", risks: ["r1"], laws: [], priority: 1, quick_win: true, phase: "Now", rank: 1, why: { sentence: "", risk_titles: [], law_names: [], benefit: 1, gap: 1, effort: 1, formula: "" } }], heatmap: [],
};

describe("action recommendations", () => {
  it("prioritizes alert triage and incidents for analysts", () => {
    const actions = actionRecommendations({ overview, role: "analyst", stats: { by_source: {}, last_seen: {}, series: [], sev_series: [], tactics: [], techniques: [], open_alerts: 2, open_incidents: 1, events_15m: 0, sim: { running: false, paused: false } }, openIncidents: 1 });
    expect(actions.map((action) => action.to)).toEqual(["/siem", "/incidents", "/framework/risks"]);
  });

  it("does not offer write actions to viewers", () => {
    const actions = actionRecommendations({ overview, role: "viewer", openIncidents: 0 });
    expect(actions.map((action) => action.to)).toEqual(["/framework/risks", "/legal", "/framework/summary"]);
  });
});
