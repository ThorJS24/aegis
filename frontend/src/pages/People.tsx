import { useQuery } from "@tanstack/react-query";
import { Mail, MapPin, Phone, Search, Users } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router";
import { Avatar } from "../components/Avatar";
import { PersonProfile } from "../components/PersonProfile";
import { StructureView } from "../components/StructureView";
import { Badge, Card, Empty, Input, PageHeader, Select, SkeletonCard, Tabs } from "../components/ui";
import type { Me } from "../lib/types";
import { get } from "../lib/api";
import { dateOnly } from "../lib/format";

interface Person {
  unit: string; manager: string;
  id: number; username: string; name: string; pronouns: string; role: string; job_title: string; department: string; location: string; bio: string; timezone: string; avatar_color: string; photo: number | null;
  responsibilities: string[]; availability: string; ooo_until: number | null; covered_by: string; phone: string; email: string; you: boolean;
}
interface Dir { people: Person[]; responsibilities: Record<string, string>; availability: Record<string, string> }
const TONE = { available: "low", busy: "med", away: "med", ooo: "crit" } as const;

/** Their own clock, so nobody phones a colleague at three in the morning. */
function localTime(tz: string, now: number): string {
  if (!tz) return "";
  try { return new Date(now).toLocaleTimeString([], { timeZone: tz, hour: "2-digit", minute: "2-digit" }); } catch { return ""; }
}

/** Who is who: roles, responsibilities in the security programme, whether they are around, and how to reach them. Only what each person chose to share. */
export default function People({ me }: { me: Me }) {
  const [tab, setTab] = useState<"directory" | "structure">("directory");
  const { data } = useQuery({ queryKey: ["people"], queryFn: () => get<Dir>("/api/people"), refetchInterval: 60_000 });
  const [q, setQ] = useState("");
  const [dept, setDept] = useState("");
  const [resp, setResp] = useState("");
  const [avail, setAvail] = useState("");
  const [now, setNow] = useState(Date.now());
  const [open, setOpen] = useState<number | null>(null);
  const canView = me.role === "analyst" || me.role === "admin";
  useEffect(() => { const t = setInterval(() => setNow(Date.now()), 30_000); return () => clearInterval(t); }, []);
  const depts = useMemo(() => [...new Set((data?.people ?? []).map((p) => p.department).filter(Boolean))].sort(), [data]);
  const rows = (data?.people ?? []).filter((p) => {
    const hay = `${p.name} ${p.username ?? ""} ${p.job_title} ${p.department} ${p.location} ${p.bio}`.toLowerCase();
    return (!q || hay.includes(q.toLowerCase())) && (!dept || p.department === dept) && (!resp || p.responsibilities.includes(resp)) && (!avail || p.availability === avail);
  });
  return (
    <div className="space-y-6">
      <PageHeader title="People" sub="Who is who, what each person is responsible for in the security programme, whether they are around, and how to reach them. Everyone controls what is shown about them under Settings, Profile." />
      <Tabs value={tab} onChange={setTab} tabs={[{ id: "directory", label: "Directory" }, { id: "structure", label: "Structure and roles" }]} />
      {tab === "structure" ? <StructureView me={me} /> : (<>
      <Card className="p-4">
        <div className="grid sm:grid-cols-[1fr_auto_auto_auto] gap-3">
          <div className="relative"><Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-muted" /><Input aria-label="Search people" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search by name, title, team or place" className="pl-9" /></div>
          <Select aria-label="Team" value={dept} onChange={(e) => setDept(e.target.value)} className="sm:w-44"><option value="">All teams</option>{depts.map((d) => <option key={d} value={d}>{d}</option>)}</Select>
          <Select aria-label="Responsibility" value={resp} onChange={(e) => setResp(e.target.value)} className="sm:w-56"><option value="">Any responsibility</option>{Object.entries(data?.responsibilities ?? {}).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</Select>
          <Select aria-label="Availability" value={avail} onChange={(e) => setAvail(e.target.value)} className="sm:w-40"><option value="">Anyone</option>{Object.entries(data?.availability ?? {}).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</Select>
        </div>
        <p className="text-xs text-muted mt-3" aria-live="polite">{rows.length} of {data?.people.length ?? 0} people</p>
      </Card>
      {!data ? <ul className="grid md:grid-cols-2 xl:grid-cols-3 gap-4" aria-busy="true">{[0, 1, 2, 3, 4, 5].map((i) => <li key={i}><SkeletonCard rows={4} /></li>)}</ul> : rows.length === 0 ? <Card><Empty icon={<Users size={20} />} title="Nobody matches" hint="Clear a filter, or search for something shorter." /></Card> : (
        <ul className="grid md:grid-cols-2 xl:grid-cols-3 gap-4">
          {rows.map((p, i) => (
            <li key={p.id} className="fade-rise" style={{ animationDelay: `${Math.min(i, 8) * 30}ms` }}>
              <Card className="p-5 h-full flex flex-col gap-3">
                <div className="flex items-start gap-3">
                  <Avatar name={p.name === p.username ? "" : p.name} username={p.username || p.name} color={p.avatar_color} size={52} userId={p.id} photo={p.photo} />
                  <div className="min-w-0 flex-1">
                    <div className="font-semibold truncate">{p.name}{p.pronouns && <span className="text-xs font-normal text-muted ml-2">{p.pronouns}</span>}{p.you && <span className="text-xs font-normal text-muted ml-2">(you)</span>}</div>
                    <div className="text-sm text-muted break-words">{[p.job_title, p.department].filter(Boolean).join(" · ") || <span className="capitalize">{p.role}</span>}</div>
                    {p.location && <div className="text-xs text-muted flex items-center gap-1 mt-0.5"><MapPin size={11} />{p.location}</div>}
                    {(p.unit || p.manager) && <div className="text-xs text-muted mt-0.5">{[p.unit, p.manager ? `reports to ${p.manager}` : ""].filter(Boolean).join(" · ")}</div>}
                  </div>
                  <Badge tone={TONE[p.availability as keyof typeof TONE] ?? "neutral"} dot>{data?.availability[p.availability] ?? p.availability}</Badge>
                </div>
                {p.availability === "ooo" && <p className="text-xs text-muted">Back {p.ooo_until ? `after ${dateOnly(p.ooo_until)}` : "later"}.{p.covered_by ? ` ${p.covered_by} is covering.` : ""}</p>}
                {p.bio && <p className="text-sm leading-relaxed line-clamp-3">{p.bio}</p>}
                {p.responsibilities.length > 0 && <div className="flex flex-wrap gap-1.5">{p.responsibilities.map((r) => <span key={r} className="px-2 h-6 inline-flex items-center rounded border border-line bg-surface2 text-xs">{data?.responsibilities[r] ?? r}</span>)}</div>}
                <div className="mt-auto pt-3 border-t border-line flex flex-wrap items-center gap-x-4 gap-y-1.5 text-xs">
                  {p.timezone && <span className="text-muted num">{localTime(p.timezone, now)} there</span>}
                  {p.email && <a href={`mailto:${p.email}`} className="inline-flex items-center gap-1 text-brand hover:underline"><Mail size={12} />{p.email}</a>}
                  {p.phone && <a href={`tel:${p.phone.replace(/[^+\d]/g, "")}`} className="inline-flex items-center gap-1 text-brand hover:underline"><Phone size={12} />{p.phone}</a>}
                  {p.you && <Link to="/settings" className="ml-auto text-brand hover:underline">Edit my profile</Link>}
                  {canView && <button type="button" onClick={() => setOpen(p.id)} className={p.you ? "text-brand hover:underline" : "ml-auto text-brand hover:underline"} aria-label={`View the full profile of ${p.name}`}>View profile</button>}
                </div>
              </Card>
            </li>
          ))}
        </ul>
      )}
      </>)}
      <PersonProfile id={open} me={me} onClose={() => setOpen(null)} />
    </div>
  );
}
