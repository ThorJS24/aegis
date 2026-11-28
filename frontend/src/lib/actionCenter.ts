import type { Overview, Role, Stats } from "./types";

export type ActionRecommendation = { text: string; why: string; to: string };

type Input = { overview: Overview; role: Role; stats?: Stats; openIncidents: number };

/**
 * Recommendations are computed from facts the Overview already has. They intentionally
 * only link to existing workspaces, so the dashboard never invents work or bypasses a
 * route's authorization check.
 */
export function actionRecommendations({ overview, role, stats, openIncidents }: Input): ActionRecommendation[] {
  const criticalRisk = overview.top_risks.find((risk) => risk.band === "critical" || risk.band === "high");
  const quickWin = overview.roadmap_preview.find((item) => item.quick_win);

  if (role === "analyst") {
    const actions: ActionRecommendation[] = [];
    if ((stats?.open_alerts ?? 0) > 0) actions.push({ text: `Triage ${stats!.open_alerts} open alert${stats!.open_alerts === 1 ? "" : "s"}`, why: "Confirm severity, scope, and whether the alerts belong to an active incident", to: "/siem" });
    if (openIncidents > 0) actions.push({ text: `Advance ${openIncidents} active incident${openIncidents === 1 ? "" : "s"}`, why: "Document containment, evidence, and reporting decisions before closure", to: "/incidents" });
    if (criticalRisk) actions.push({ text: `Investigate the highest-risk exposure: ${criticalRisk.title}`, why: `${criticalRisk.band} risk · score ${criticalRisk.live}${criticalRisk.observed ? ` · ${criticalRisk.observed} recent alert${criticalRisk.observed === 1 ? "" : "s"}` : ""}`, to: "/framework/risks" });
    return actions;
  }

  if (role === "viewer") {
    const actions: ActionRecommendation[] = [];
    if (criticalRisk) actions.push({ text: `Review the highest-risk exposure: ${criticalRisk.title}`, why: `${criticalRisk.band} risk · score ${criticalRisk.live}; use the register to see linked controls and ownership`, to: "/framework/risks" });
    if (overview.compliance.gap > 0) actions.push({ text: `Review ${overview.compliance.gap} legal compliance gap${overview.compliance.gap === 1 ? "" : "s"}`, why: "See the affected obligations and the controls that support them", to: "/legal" });
    actions.push({ text: "Review the executive security summary", why: "Use the current posture, trend, risk, and incident measures for decisions", to: "/framework/summary" });
    return actions;
  }

  const actions: ActionRecommendation[] = [];
  if (criticalRisk) actions.push({ text: `Reduce the risk: ${criticalRisk.title}`, why: `${criticalRisk.band} (score ${criticalRisk.live}); strengthen ${criticalRisk.controls.length} linked controls`, to: "/framework/risks" });
  if (overview.assessed < overview.controls_total) actions.push({ text: `Finish the assessment: ${overview.controls_total - overview.assessed} controls not rated`, why: "Unrated controls count as not in place", to: "/framework/controls" });
  if (overview.capped > 0) actions.push({ text: `Add evidence for ${overview.capped} claims of Managed or better`, why: "Without evidence or a second person's sign-off they count as Defined", to: "/framework/controls" });
  if (quickWin) actions.push({ text: `Quick win: ${quickWin.title}`, why: `${quickWin.risks.length} risks and ${quickWin.laws.length} legal obligations, effort ${quickWin.effort} of 5`, to: "/framework/roadmap" });
  return actions;
}
