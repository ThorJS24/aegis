import { Compass } from "lucide-react";
import { Link, useLocation, useNavigate } from "react-router";
import { Button } from "../components/ui";

const GOOD = [["/", "Overview"], ["/framework/risks", "Risks"], ["/incidents", "Incidents"], ["/learn", "Learn"], ["/protocols", "Protocols"], ["/settings", "Settings"]] as const;

/** An address the app does not have. Says so, shows what was asked for, and offers the way back, rather than quietly landing somewhere else. */
export default function NotFound() {
  const { pathname } = useLocation();
  const nav = useNavigate();
  return (
    <div className="card p-8 max-w-xl mx-auto text-center mt-10" role="alert">
      <Compass size={28} className="mx-auto text-muted" aria-hidden />
      <h1 className="text-lg font-semibold mt-3">There is no page here</h1>
      <p className="text-sm text-muted mt-1.5 leading-relaxed">Nothing lives at <span className="font-mono break-all">{pathname}</span>. The link may be old or mistyped, or the page may have moved. You can also press <kbd className="px-1 rounded border border-line text-xs">Ctrl</kbd> <kbd className="px-1 rounded border border-line text-xs">K</kbd> to search.</p>
      <div className="flex justify-center gap-2 mt-5"><Button variant="primary" onClick={() => nav("/")}>Go to the Overview</Button><Button variant="ghost" onClick={() => nav(-1)}>Go back</Button></div>
      <div className="flex flex-wrap justify-center gap-x-4 gap-y-1 mt-5 text-sm">{GOOD.slice(1).map(([to, label]) => <Link key={to} to={to} className="text-brand hover:underline">{label}</Link>)}</div>
    </div>
  );
}
