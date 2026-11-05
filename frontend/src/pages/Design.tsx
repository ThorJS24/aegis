import { useState } from "react";
import { Row, Stack, Grid, Truncate } from "../components/primitives";
import { ErrorState } from "../components/states";
import { Badge, Button, Card, CardHeader, Empty, PageHeader, Skeleton, useToast, type Tone } from "../components/ui";

const TONES: Tone[] = ["neutral", "brand", "crit", "high", "med", "low", "accent"];
const LONG = "Internet reaches internal systems without a firewall in the path, and the reachable list keeps growing as the map does";

function Sample({ title, code, children }: { title: string; code: string; children: React.ReactNode }) {
  return (
    <Card>
      <CardHeader title={title} />
      <div className="px-5 pb-5 space-y-3">
        <div className="rounded-xl border border-line p-4 bg-surface2/40 overflow-hidden">{children}</div>
        <pre className="text-[11px] leading-relaxed font-mono text-muted bg-surface2 rounded-lg p-3 overflow-x-auto whitespace-pre">{code}</pre>
      </div>
    </Card>
  );
}

/** The building blocks and the rules that keep layouts from breaking, with live examples you can squeeze. */
export default function Design() {
  const toast = useToast();
  const [w, setW] = useState(100);
  return (
    <div className="space-y-6 max-w-5xl">
      <PageHeader title="Design system" sub="The pieces every page is built from and the three rules that stop labels overlapping and text being cut off. Drag the width slider to squeeze the examples." />
      <Card className="p-5 space-y-2">
        <div className="font-semibold text-sm">Three rules</div>
        <ol className="text-sm text-muted space-y-1.5 list-decimal pl-5">
          <li><b className="text-ink">A flex child that holds text needs min-w-0</b>, or it cannot shrink below its text and pushes its neighbours out.</li>
          <li><b className="text-ink">A row that can run out of room must wrap.</b> Use Row, not a bare flex.</li>
          <li><b className="text-ink">Badges and icons are shrink-0; titles are min-w-0.</b> The badge keeps its whole word and the title gives way.</li>
        </ol>
        <label className="flex items-center gap-3 text-xs text-muted pt-2">Example width <input type="range" min={30} max={100} value={w} onChange={(e) => setW(Number(e.target.value))} aria-label="Example width" className="flex-1 max-w-xs" /> <span className="num w-10">{w}%</span></label>
      </Card>

      <div style={{ width: `${w}%` }} className="space-y-6 transition-[width]">
        <Sample title="Row" code={'<Row justify="between">\n  <Badge className="shrink-0">Critical</Badge>\n  <span className="text-xs shrink-0">−30 points</span>\n</Row>\n<p className="break-words">{title}</p>'}>
          <Stack gap={2}>
            <Row justify="between"><Badge tone="crit" className="shrink-0">Critical</Badge><span className="text-xs text-muted shrink-0">−30 points</span></Row>
            <p className="text-sm font-medium break-words">{LONG}</p>
          </Stack>
        </Sample>
        <Sample title="Grid" code={'<Grid min="12rem">\n  <Card>…</Card>\n</Grid>'}>
          <Grid min="10rem">{["Overview", "Inbox", "SIEM", "Incidents", "Audit"].map((t) => <div key={t} className="rounded-lg border border-line bg-surface px-3 py-2 text-sm">{t}</div>)}</Grid>
        </Sample>
        <Sample title="Truncate" code={'<Truncate>{text}</Truncate>\n<Truncate lines={2}>{text}</Truncate>'}>
          <Stack gap={2}><Truncate className="text-sm">{LONG}</Truncate><Truncate lines={2} className="text-sm text-muted">{LONG + ". " + LONG}</Truncate></Stack>
        </Sample>
      </div>

      <Sample title="Buttons" code={'<Button variant="primary">Save</Button>'}>
        <Row>{(["primary", "outline", "ghost", "danger"] as const).map((v) => <Button key={v} variant={v}>{v}</Button>)}<Button size="sm">small</Button><Button loading>loading</Button><Button disabled>disabled</Button></Row>
      </Sample>
      <Sample title="Badges" code={'<Badge tone="crit">Critical</Badge>'}>
        <Row>{TONES.map((t) => <Badge key={t} tone={t}>{t}</Badge>)}<Badge tone="med" dot>with a dot</Badge></Row>
      </Sample>
      <Grid min="20rem">
        <Card><Empty title="Nothing here yet" hint="An empty state says what the list is for and what to do next." action={<Button size="sm">Do the next thing</Button>} /></Card>
        <ErrorState title="This could not be loaded" detail="An error state says what failed in plain words and offers a retry." onRetry={() => toast("Retrying…", "info")} />
      </Grid>
      <Sample title="Loading" code={'<Skeleton className="h-12" />'}><Stack gap={2}><Skeleton className="h-10" /><Skeleton className="h-10" /></Stack></Sample>
      <Sample title="Toast" code={'const toast = useToast();\ntoast("Saved", "ok")'}><Row>{(["ok", "info", "error"] as const).map((k) => <Button key={k} size="sm" onClick={() => toast(`This is a ${k} message`, k)}>{k}</Button>)}</Row></Sample>
    </div>
  );
}
