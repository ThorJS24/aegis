/** Page titles for the browser tab and for screen readers when the page changes. Longest matching prefix wins. */
const TITLES: [string, string][] = [
  ["/framework/risks", "Risk register"], ["/framework/controls", "Controls and assessment"], ["/framework/frameworks", "Frameworks"], ["/framework/soa", "Statement of applicability"],
  ["/framework/compliance", "Legal compliance"], ["/framework/checklists", "Checklists"], ["/framework/policies", "Policies"], ["/framework/treatment", "Risk treatment"],
  ["/framework/awareness", "Awareness"], ["/framework/procedures", "Procedures"], ["/framework/roadmap", "Roadmap"], ["/framework/tasks", "Remediation board"],
  ["/framework/continuity", "Continuity"], ["/framework/metrics", "Metrics"], ["/framework/selfchecks", "Self-checks"], ["/framework/summary", "Executive summary"],
  ["/legal/review", "Counsel review"], ["/legal", "Legal advisor"], ["/siem", "SIEM"], ["/incidents", "Incidents"], ["/detections", "Detections"], ["/malware", "Malware case"], ["/cases", "Cases"],["/inbox", "Inbox"],
  ["/assets", "Assets and sources"], ["/vulns", "Vulnerabilities"], ["/network", "Network map"], ["/people", "People"], ["/surface", "Attack surface"], ["/crypto", "Cryptography lab"], ["/email", "E-mail checker"], ["/privacy", "Privacy"],
  ["/registers", "Registers"], ["/briefings", "Public briefings"], ["/lab", "Attack lab"], ["/audit", "Audit and forensics"], ["/settings", "Settings"], ["/learn/print", "Lesson handout"], ["/learn", "Walkthrough"], ["/protocols", "How the internet works"], ["/architecture", "Tech stack"], ["/organisation", "Organisation and design"], ["/scope", "Scope and limits"], ["/design", "Design system"],
];

export function pageTitle(pathname: string): string {
  if (pathname === "/" || pathname === "") return "Overview";
  const hit = TITLES.filter(([p]) => pathname === p || pathname.startsWith(p + "/")).sort((a, b) => b[0].length - a[0].length)[0];
  return hit ? hit[1] : "Aegis";
}

export const documentTitle = (pathname: string, unread: number) => `${unread > 0 ? `(${unread > 9 ? "9+" : unread}) ` : ""}${pageTitle(pathname)} · Aegis`;
