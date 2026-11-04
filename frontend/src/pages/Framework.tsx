import { NavLink, Outlet, useLocation } from "react-router";
import { cx } from "../components/ui";

const GROUPS = [
  { name: "Assess", tabs: [
    { to: "/framework/risks", label: "Risk register" },
    { to: "/framework/controls", label: "Controls and assessment" },
    { to: "/framework/frameworks", label: "Frameworks" },
    { to: "/framework/soa", label: "Statement of applicability" },
    { to: "/framework/compliance", label: "Legal compliance" },
    { to: "/framework/checklists", label: "Checklists" },
  ] },
  { name: "Govern", tabs: [
    { to: "/framework/policies", label: "Policies" },
    { to: "/framework/treatment", label: "Risk treatment" },
    { to: "/framework/awareness", label: "Awareness" },
    { to: "/framework/procedures", label: "Procedures" },
  ] },
  { name: "Act", tabs: [
    { to: "/framework/roadmap", label: "Roadmap" },
    { to: "/framework/tasks", label: "Remediation board" },
    { to: "/framework/continuity", label: "Continuity" },
  ] },
  { name: "Measure", tabs: [
    { to: "/framework/metrics", label: "Metrics" },
    { to: "/framework/selfchecks", label: "Self-checks" },
    { to: "/framework/summary", label: "Executive summary" },
  ] },
];

/** One home for everything that makes up the security framework: four groups, each with its own tabs. */
export default function Framework() {
  const { pathname } = useLocation();
  const group = GROUPS.find((g) => g.tabs.some((t) => pathname.startsWith(t.to))) ?? GROUPS[0];
  return (
    <div>
      <div className="no-print -mt-1 mb-3 flex flex-wrap gap-1.5" role="navigation" aria-label="Framework areas">
        {GROUPS.map((g) => (
          <NavLink key={g.name} to={g.tabs[0].to}
            className={cx("h-7 px-3 rounded-full text-xs font-medium border transition-colors grid items-center", g === group ? "bg-brand/12 text-ink border-brand/40" : "text-muted border-line hover:text-ink hover:bg-surface2")}
            aria-current={g === group ? "page" : undefined}>{g.name}</NavLink>
        ))}
      </div>
      <nav className="no-print flex gap-1 border-b border-line mb-7 overflow-x-auto" aria-label={`${group.name} sections`}>
        {group.tabs.map((t) => (
          <NavLink key={t.to} to={t.to}
            className={({ isActive }) => cx("relative px-3.5 h-10 grid items-center text-sm font-medium whitespace-nowrap transition-colors", isActive ? "text-ink" : "text-muted hover:text-ink")}>
            {({ isActive }) => <>{t.label}{isActive && <span className="absolute left-2 right-2 -bottom-px h-0.5 rounded-full bg-brand" />}</>}
          </NavLink>
        ))}
      </nav>
      <Outlet />
    </div>
  );
}
