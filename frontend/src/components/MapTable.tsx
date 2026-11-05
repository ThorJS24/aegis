import { Badge, cx } from "./ui";

export interface TNode { id: string; label: string; kind: string; zone: string; links: number; findings: number }
export interface TLink { id: string; from: string; to: string; proto: string; port: number; risky: boolean }

/**
 * The network map as two plain tables: devices and links. Everything the diagram shows is here too, in an order a screen reader and a keyboard
 * can walk, and in a form that can be copied. Choosing a row selects that device or link, exactly as clicking it on the diagram does.
 */
export function MapTable({ nodes, links, selected, onNode, onLink }: { nodes: TNode[]; links: TLink[]; selected: string | null; onNode: (id: string) => void; onLink: (id: string) => void }) {
  const cell = "px-3 py-2 text-left";
  return (
    <div className="p-4 space-y-5 overflow-x-auto" role="region" aria-label="Network map as tables" tabIndex={0}>
      <section>
        <h3 className="text-sm font-semibold mb-2">Devices <span className="text-muted font-normal">({nodes.length})</span></h3>
        <table className="w-full text-sm border-collapse">
          <thead className="text-xs text-muted"><tr className="border-b border-line"><th className={cell}>Device</th><th className={cell}>Type</th><th className={cell}>Zone</th><th className={cn(cell)}>Links</th><th className={cell}>Findings</th></tr></thead>
          <tbody className="divide-y divide-line">
            {nodes.map((n) => (
              <tr key={n.id} className={cx(selected === n.id && "bg-brand/10")}>
                <td className={cell}><button type="button" onClick={() => onNode(n.id)} aria-pressed={selected === n.id} className="font-medium hover:text-brand text-left">{n.label}</button></td>
                <td className={cell + " text-muted"}>{n.kind}</td><td className={cell + " text-muted"}>{n.zone}</td>
                <td className={cell + " num"}>{n.links}</td>
                <td className={cell}>{n.findings ? <Badge tone="high">{n.findings}</Badge> : <span className="text-muted">none</span>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
      <section>
        <h3 className="text-sm font-semibold mb-2">Links <span className="text-muted font-normal">({links.length})</span></h3>
        {links.length === 0 ? <p className="text-sm text-muted">No devices are connected yet.</p> : (
          <table className="w-full text-sm border-collapse">
            <thead className="text-xs text-muted"><tr className="border-b border-line"><th className={cell}>From</th><th className={cell}>To</th><th className={cell}>Protocol</th><th className={cell}>Port</th><th className={cell}>Note</th></tr></thead>
            <tbody className="divide-y divide-line">
              {links.map((l) => (
                <tr key={l.id} className={cx(selected === l.id && "bg-brand/10")}>
                  <td className={cell}><button type="button" onClick={() => onLink(l.id)} aria-pressed={selected === l.id} className="hover:text-brand text-left">{l.from}</button></td>
                  <td className={cell}>{l.to}</td><td className={cell + " text-muted uppercase"}>{l.proto}</td>
                  <td className={cell + " num"}>{l.port || "any"}</td>
                  <td className={cell}>{l.risky ? <Badge tone="crit">administration or database port</Badge> : !l.port ? <Badge tone="med">no port filter</Badge> : null}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </div>
  );
}
const cn = (...a: string[]) => a.join(" ");
