import { useQuery } from "@tanstack/react-query";
import { Check, X } from "lucide-react";
import { bytes } from "../components/CapacityCard";
import { Card, CardHeader, PageHeader } from "../components/ui";
import { get } from "../lib/api";

const FITS = [
  "One organisation, one site or a small group of sites, with a security team of a few people.",
  "Teaching and assessing security and privacy practice: the framework scores, registers, legal clocks and guided attack lessons are built for this.",
  "Collecting and correlating logs from the sources you point at it, raising alerts, and keeping a tamper-evident record of what people did.",
  "A single server on SQLite, or several workers on PostgreSQL with Redis for shared state.",
];
const NOT = [
  ["It is not antivirus or endpoint protection.", "It reads logs and events other systems send. It does not scan files or stop processes on a machine."],
  ["It is not a replacement for a large-scale SIEM.", "Run the capacity benchmark in Settings to see the write speed of this machine. The full pipeline (detection, enrichment, live push) is slower than that raw number."],
  ["The machine-learning models are small teaching models.", "They show their false-alarm rate and what a positive result is worth at realistic base rates, and a human decides. They were not tuned on your traffic."],
  ["The network map, device consoles and the malware-case lab terminal are simulations.", "Vendors, firmware and addresses are fictional and derived from the map you draw. The lab terminal answers from a small model of one Windows and one Ubuntu machine that keeps its state while the page is open. Nothing runs on a real machine and nothing is scanned."],
  ["It does not give legal advice or certification.", "The legal clocks, penalties and drafts cite their sources and a last-checked date, and a lawyer should confirm them. Framework levels are self-assessments; a certificate comes from an auditor."],
  ["Audit anchoring raises the bar; it does not make forgery impossible.", "An attacker who controls the server, the anchor destination and the signing key can still forge history."],
  ["Backups cover SQLite installs.", "On PostgreSQL, back the database up with pg_dump and keep the uploads folder and key files with it."],
];

/** What this product is for, what it is not, and the numbers measured on this install. */
export default function Scope() {
  const { data } = useQuery({ queryKey: ["capacity"], queryFn: () => get<{ benchmark: { events_per_second: number } | null; events_per_day: number; database_bytes: number; backend: string }>("/api/capacity") });
  return (
    <div className="space-y-6 max-w-4xl">
      <PageHeader title="Scope and limits" sub="What Aegis is built for, what it is not, and where its limits are. Read this before relying on it for something it was not designed to do." />
      <Card>
        <CardHeader title="Built for" />
        <ul className="px-5 pb-5 space-y-2">{FITS.map((t) => <li key={t} className="flex gap-2.5 text-sm"><Check size={16} className="text-low shrink-0 mt-0.5" aria-hidden />{t}</li>)}</ul>
      </Card>
      <Card>
        <CardHeader title="Not built for" />
        <ul className="px-5 pb-5 space-y-3">{NOT.map(([a, b]) => <li key={a} className="flex gap-2.5 text-sm"><X size={16} className="text-high shrink-0 mt-0.5" aria-hidden /><div><span className="font-medium">{a}</span> <span className="text-muted">{b}</span></div></li>)}</ul>
      </Card>
      <Card>
        <CardHeader title="Measured on this install" sub="Updated from the live database; the write speed appears once an administrator runs the benchmark in Settings, Capacity." />
        <dl className="px-5 pb-5 grid sm:grid-cols-3 gap-3 text-sm">
          <div className="rounded-xl border border-line p-3"><dt className="text-xs text-muted">Events a day</dt><dd className="text-lg font-semibold num">{data ? data.events_per_day.toLocaleString() : "…"}</dd></div>
          <div className="rounded-xl border border-line p-3"><dt className="text-xs text-muted">Database ({data?.backend ?? "…"})</dt><dd className="text-lg font-semibold num">{data ? bytes(data.database_bytes) : "…"}</dd></div>
          <div className="rounded-xl border border-line p-3"><dt className="text-xs text-muted">Raw write speed</dt><dd className="text-lg font-semibold num">{data?.benchmark ? `${data.benchmark.events_per_second.toLocaleString()} events/s` : "not measured yet"}</dd></div>
        </dl>
      </Card>
    </div>
  );
}
