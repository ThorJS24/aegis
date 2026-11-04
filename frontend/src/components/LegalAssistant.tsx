import { useMutation } from "@tanstack/react-query";
import { ShieldAlert, Sparkles } from "lucide-react";
import { useState } from "react";
import { Badge, Button, Input, useToast } from "./ui";
import { post } from "../lib/api";
import type { AiAnswer } from "../lib/types";

const NOTE: Record<string, string> = {
  fallback: "The AI model was not available, so these are the closest passages from the knowledge base.",
  ungrounded: "The model's answer could not be tied to a real passage, so it was withheld.",
  blocked: "This question was stopped by the prompt-injection filter.",
  not_covered: "The knowledge base does not cover this.",
  no_match: "Nothing in the knowledge base matches.",
};

/** AI answer grounded in the curated law passages. Every claim must cite a passage; invented citations are dropped on the server. */
export function LegalAssistant() {
  const toast = useToast();
  const [q, setQ] = useState("");
  const ask = useMutation({ mutationFn: (text: string) => post<AiAnswer>("/api/legal/ai", { q: text }), onError: (e) => toast((e as Error).message, "error") });
  const r = ask.data;
  return (
    <div>
      <form onSubmit={(e) => { e.preventDefault(); q.trim().length >= 3 && ask.mutate(q.trim()); }} className="flex gap-3">
        <div className="relative flex-1"><Sparkles size={15} className="absolute left-3 top-1/2 -translate-y-1/2 text-brand" />
          <Input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Ask in your own words, e.g. “our vendor leaked student data, who do we tell and by when?”" className="pl-9 h-10" aria-label="Ask the AI assistant a legal question" maxLength={400} /></div>
        <Button type="submit" variant="primary" loading={ask.isPending} className="h-10">Ask</Button>
      </form>
      <p className="text-xs text-muted mt-2">Personal details such as e-mails, phone and card numbers are removed before the question leaves your server. Nothing about your organisation is sent.</p>
      {r && (
        <div className="mt-5 space-y-4" aria-live="polite">
          <div className="rounded-xl border border-line bg-surface2 p-4">
            <div className="flex flex-wrap items-center gap-2 mb-2">
              {r.mode === "grounded" ? <Badge tone="brand" dot>AI answer</Badge> : <Badge tone={r.mode === "blocked" ? "crit" : "med"}>{r.mode === "blocked" ? <><ShieldAlert size={12} className="mr-1" />Blocked</> : "No AI answer"}</Badge>}
              {r.redactions > 0 && <Badge>{r.redactions} detail{r.redactions > 1 ? "s" : ""} removed before sending</Badge>}
              {r.verify && <Badge tone="high">Contains items marked "verify"</Badge>}
            </div>
            <p className="text-sm leading-relaxed whitespace-pre-line">{r.answer}</p>
            {NOTE[r.mode] && r.mode !== "no_match" && r.mode !== "not_covered" && <p className="text-xs text-muted mt-2">{NOTE[r.mode]}</p>}
          </div>
          {r.sources.length > 0 && (
            <div>
              <div className="text-xs font-medium text-muted mb-2">{r.mode === "grounded" ? "Sources it relied on" : "Closest passages"}</div>
              <ul className="space-y-2">
                {r.sources.map((s) => (
                  <li key={s.id} className="rounded-xl border border-line p-3">
                    <div className="flex flex-wrap items-center gap-2"><Badge className="font-mono">{s.id}</Badge><span className="text-sm font-medium">{s.title}</span>{s.verify && <Badge tone="high">Verify</Badge>}</div>
                    <p className="text-sm text-muted mt-1.5 leading-relaxed">{s.text}</p>
                    {s.source && <div className="text-xs text-muted mt-1">Source: {s.source}</div>}
                  </li>
                ))}
              </ul>
            </div>
          )}
          <p className="text-xs text-muted">{r.notice}</p>
        </div>
      )}
    </div>
  );
}
