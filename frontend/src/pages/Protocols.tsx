import { useSearchParams } from "react-router";
import type { Me } from "../lib/types";
import { ProtocolPlayer } from "../components/ProtocolPlayer";
import { cx, PageHeader, Segmented } from "../components/ui";
import { PROTOCOLS } from "../lib/protocols";

const LAYER = { 7: "Application", 4: "Transport", 3: "Network", 2: "Link" } as const;
const GROUPS = [["all", "All"], ["core", "Core"], ["application", "Application"], ["security", "Security"], ["attacks", "Attacks"]] as const;
type Group = (typeof GROUPS)[number][0];

/** How the internet works, packet by packet: each lesson plays a real exchange on a small network and lets you take every packet apart. */
export default function Protocols({ me }: { me: Me }) {
  const [sp, setSp] = useSearchParams();
  const proto = PROTOCOLS.find((p) => p.id === sp.get("p")) ?? PROTOCOLS[0];
  const g = (GROUPS.find(([id]) => id === sp.get("g"))?.[0] ?? "all") as Group;
  const shown = PROTOCOLS.filter((p) => g === "all" || p.group === g);
  const count = (id: Group) => (id === "all" ? PROTOCOLS.length : PROTOCOLS.filter((p) => p.group === id).length);
  const pick = (next: Partial<{ p: string; g: string }>) => setSp({ p: next.p ?? proto.id, g: next.g ?? g }, { replace: true });
  return (
    <div className="space-y-6">
      <PageHeader title="How the internet works" sub={`Every attack in Aegis abuses an ordinary protocol behaving as designed. Watch ${PROTOCOLS.length} of them work, packet by packet, then open any packet to see its real bytes and where it can be abused.`} />
      <Segmented value={g} onChange={(id) => pick({ g: id })} options={GROUPS.map(([id, label]) => ({ value: id, label: <span>{label} <span className="num text-muted ml-0.5">{count(id)}</span></span> }))} />
      <div className="grid grid-cols-2 md:grid-cols-4 xl:grid-cols-7 gap-2" role="tablist" aria-label="Protocols">
        {shown.map((p) => (
          <button type="button" key={p.id} role="tab" aria-selected={p.id === proto.id} onClick={() => pick({ p: p.id })}
            className={cx("text-left rounded-xl border p-3 transition-colors", p.id === proto.id ? "border-brand bg-brand/5" : "border-line bg-surface hover:bg-surface2")}>
            <div className="text-[11px] text-muted num">{String(PROTOCOLS.indexOf(p) + 1).padStart(2, "0")} · {LAYER[p.osi]}</div>
            <div className="text-[13px] font-medium leading-tight mt-0.5">{p.name}</div>
            <div className="text-[11px] text-muted mt-0.5">{p.title}</div>
          </button>
        ))}
      </div>
      <ProtocolPlayer key={proto.id} proto={proto} canRun={me.role !== "viewer"} />
      <p className="text-xs text-muted max-w-prose leading-relaxed">The packets are built in the browser from the RFC and standard layouts, with computed checksums and lengths, and use documentation addresses (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24). They are an accurate illustration of an exchange, not a capture of real traffic. Keys, signatures, nonces and ciphertext are placeholder bytes: real ones look just as random, which is the point.</p>
    </div>
  );
}
