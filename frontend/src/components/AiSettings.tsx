import { useMutation, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, KeyRound } from "lucide-react";
import { useState } from "react";
import { Button, Card, CardHeader, Input, Label, Select, Skeleton, Toggle, useToast } from "./ui";
import { post, put } from "../lib/api";
import { useAiStatus } from "../lib/queries";

/** Admin: connect the hosted model used by the legal assistant. The key is stored encrypted and is never shown again. */
export function AiSettings() {
  const qc = useQueryClient();
  const toast = useToast();
  const { data, isLoading } = useAiStatus();
  const [key, setKey] = useState("");
  const refresh = () => { qc.invalidateQueries({ queryKey: ["ai-status"] }); };
  const err = (e: unknown) => toast((e as Error).message, "error");
  const save = useMutation({ mutationFn: (b: Record<string, unknown>) => put("/api/ai/settings", b), onSuccess: () => { refresh(); setKey(""); toast("Saved", "ok"); }, onError: err });
  const test = useMutation({ mutationFn: () => post<{ ok: boolean; model: string }>("/api/ai/test"), onSuccess: (r) => toast(`Connected to ${r.model}`, "ok"), onError: err });
  if (isLoading || !data) return <Skeleton className="h-64" />;
  return (
    <Card>
      <CardHeader title="AI legal assistant" sub="Answers legal questions from the built-in knowledge base using a hosted model (Groq). It must cite real passages, and answers without a valid citation are withheld." />
      <div className="px-5 pb-5 space-y-5">
        <div className="flex items-center gap-3 text-sm">
          {data.configured ? <><CheckCircle2 size={16} className="text-low" />An API key is stored (encrypted). It cannot be viewed again, only replaced.</> : <><KeyRound size={16} className="text-muted" />No API key yet. Create one in the Groq console and paste it below.</>}
        </div>
        <form className="grid sm:grid-cols-[1fr_auto] gap-3 items-end" onSubmit={(e) => { e.preventDefault(); key && save.mutate({ api_key: key }); }}>
          <div><Label htmlFor="gk">{data.configured ? "Replace API key" : "API key"}</Label><Input id="gk" type="password" autoComplete="off" spellCheck={false} value={key} onChange={(e) => setKey(e.target.value.trim())} placeholder="gsk_…" maxLength={200} /></div>
          <Button type="submit" variant="primary" loading={save.isPending} disabled={!key}>Save key</Button>
        </form>
        <div className="grid sm:grid-cols-2 gap-4">
          <div><Label htmlFor="gm">Model</Label><Select id="gm" value={data.model} onChange={(e) => save.mutate({ model: e.target.value })}>{data.models.map((m) => <option key={m}>{m}</option>)}</Select></div>
          <div className="flex items-end"><Button onClick={() => test.mutate()} loading={test.isPending} disabled={!data.configured}>Test connection</Button></div>
        </div>
        <label className="flex items-start gap-3 text-sm"><Toggle checked={data.guard} onChange={(v) => save.mutate({ guard: v })} label="Screen questions for prompt injection" /><span>Screen questions with Llama Prompt Guard 2 before answering<span className="block text-xs text-muted">Recommended. Questions that try to change the assistant's behaviour are stopped.</span></span></label>
        <label className="flex items-start gap-3 text-sm"><Toggle checked={data.enabled} onChange={(v) => save.mutate({ enabled: v })} label="Turn the AI assistant on" /><span>Turn the AI assistant on for everyone<span className="block text-xs text-muted">Each person can ask up to 12 questions a minute and 300 a day. Only the redacted question and public-law passages are sent, never your organisation's data.</span></span></label>
      </div>
    </Card>
  );
}
