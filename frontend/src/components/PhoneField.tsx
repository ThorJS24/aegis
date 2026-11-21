import { useQuery } from "@tanstack/react-query";
import { Check, X } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { get, post } from "../lib/api";
import { Input, Label, Select } from "./ui";

export interface PhoneReading { valid: boolean; error: string; e164: string; international: string; national: string; country: string; region: string; type?: string }
interface Regions { default: string; regions: { region: string; code: number }[] }

const names = (() => { try { return new Intl.DisplayNames(["en"], { type: "region" }); } catch { return null; } })();
const nameOf = (r: string) => { try { return names?.of(r) || r; } catch { return r; } };

/** Country choices, with the administrator's default first and the rest by name. */
export function useRegions() {
  const q = useQuery({ queryKey: ["phone-regions"], queryFn: () => get<Regions>("/api/auth/phone/regions"), staleTime: Infinity });
  const list = useMemo(() => {
    const all = (q.data?.regions ?? []).map((r) => ({ ...r, name: nameOf(r.region) })).sort((a, b) => a.name.localeCompare(b.name));
    const d = q.data?.default, first = all.find((r) => r.region === d);
    return first ? [first, ...all.filter((r) => r !== first)] : all;
  }, [q.data]);
  return { list, defaultRegion: q.data?.default ?? "IN" };
}

/**
 * A phone number box that reads the number the way people type it. Brackets, hyphens, dots and spaces are fine, a leading plus or 00 names the country,
 * a leading 0 is dropped, and a number with no country code is read in the country chosen beside it. Underneath, a live line says what it understood
 * (or why it cannot be used) before anything is sent. Typing a plus and a country code moves the country picker to match.
 */
export function PhoneField({ id, label, value, onChange, onReading, region, onRegion }: {
  id: string; label: string; value: string; onChange: (v: string) => void; onReading?: (r: PhoneReading | null) => void; region: string; onRegion: (r: string) => void;
}) {
  const { list, defaultRegion } = useRegions();
  const [reading, setReading] = useState<PhoneReading | null>(null);
  const [busy, setBusy] = useState(false);
  const chosen = region || defaultRegion;

  // biome-ignore lint/correctness/useExhaustiveDependencies: onReading and onRegion are the parent's setters and change every render; the reading depends on the number and the country only
  useEffect(() => {
    if (!value.trim()) { setReading(null); onReading?.(null); return; }
    let live = true;
    setBusy(true);
    const t = setTimeout(async () => {
      try {
        const r = await post<PhoneReading>("/api/auth/phone/check", { phone: value, region: chosen });
        if (!live) return;
        setReading(r); onReading?.(r);
        // a number that names its own country should move the picker, so what is shown matches what will be sent
        if (r.valid && /^\s*(\+|00)/.test(value) && r.region && r.region !== chosen) onRegion(r.region);
      } catch { if (live) { setReading(null); onReading?.(null); } } finally { if (live) setBusy(false); }
    }, 300);
    return () => { live = false; clearTimeout(t); };
  }, [value, chosen]);

  return (
    <div>
      <Label htmlFor={id}>{label}</Label>
      <div className="flex gap-2">
        <Select aria-label="Country" value={chosen} onChange={(e) => onRegion(e.target.value)} className="w-44 shrink-0">
          {list.map((r) => <option key={r.region} value={r.region}>{r.name} (+{r.code})</option>)}
        </Select>
        <Input id={id} type="tel" inputMode="tel" value={value} onChange={(e) => onChange(e.target.value)} placeholder="98765 43210" autoComplete="tel" aria-describedby={`${id}-read`} />
      </div>
      <p id={`${id}-read`} className="mt-1.5 text-xs min-h-4 leading-snug" aria-live="polite">
        {!value.trim() ? <span className="text-muted">Any way of writing it works: 98765 43210, 098765-43210, (+91) 98765 43210 or 0091 98765 43210.</span>
          : reading?.valid ? <span className="inline-flex items-center gap-1.5 text-ink"><Check size={13} className="text-low shrink-0" />Will use <span className="font-medium num">{reading.international}</span><span className="text-muted">· {reading.country || reading.region} · {reading.type}</span></span>
          : reading ? <span className="inline-flex items-start gap-1.5 text-crit"><X size={13} className="shrink-0 mt-0.5" />{reading.error}</span>
          : busy ? <span className="text-muted">Checking…</span> : null}
      </p>
    </div>
  );
}
