import { useMutation, useQuery } from "@tanstack/react-query";
import { Mail, Send } from "lucide-react";
import { useState } from "react";
import { get, post } from "../lib/api";
import { Button, Card, CardHeader, Modal, Segmented, useToast } from "./ui";

interface Tpl { id: string; label: string; about: string }
interface Preview { subject: string; html: string; text: string }

/** Every message Aegis can send, shown exactly as it is built, with a button to mail a sample to yourself. */
export function MailTemplates() {
  const toast = useToast();
  const { data } = useQuery({ queryKey: ["mail-templates"], queryFn: () => get<{ templates: Tpl[] }>("/api/settings/notify/templates"), staleTime: Infinity });
  const [open, setOpen] = useState<Tpl | null>(null);
  const [dark, setDark] = useState<"light" | "dark">("light");
  const [width, setWidth] = useState<"desktop" | "phone">("desktop");
  const { data: pv } = useQuery({ queryKey: ["mail-template", open?.id], enabled: !!open, queryFn: () => get<Preview>(`/api/settings/notify/templates/${open?.id}`) });
  const send = useMutation({
    mutationFn: (id: string) => post<{ sent_to: number }>(`/api/settings/notify/templates/${id}/send`),
    onSuccess: (r) => toast(`Sample sent to ${r.sent_to} address${r.sent_to === 1 ? "" : "es"}. Check the inbox, and spam the first time.`, "ok"),
    onError: (e) => toast((e as Error).message, "error"),
  });
  // The message loads as its own document (not inline), under a policy that allows only its own styles, so its phone and dark rules apply as they would in a mail client.
  const src = open ? `/api/settings/notify/templates/${open.id}/render?scheme=${dark}` : "";
  return (
    <Card>
      <CardHeader title="E-mail templates" icon={<Mail size={16} />} sub="Every message Aegis sends, built from one layout that works in Gmail, Outlook, Apple Mail and on phones, with a dark version and a plain-text copy. Preview one, or send yourself a sample." />
      <ul className="divide-y divide-line border-t border-line">
        {(data?.templates ?? []).map((t) => (
          <li key={t.id} className="px-5 py-3 flex items-center gap-3 flex-wrap">
            <div className="min-w-0 flex-1"><div className="text-sm font-medium">{t.label}</div><div className="text-xs text-muted">{t.about}</div></div>
            <Button size="sm" onClick={() => setOpen(t)}>Preview</Button>
            <Button size="sm" icon={<Send size={13} />} loading={send.isPending && send.variables === t.id} onClick={() => send.mutate(t.id)}>Send me a sample</Button>
          </li>
        ))}
      </ul>
      <Modal open={!!open} onClose={() => setOpen(null)} title={open?.label ?? ""} width={820}>
        {pv ? (
          <div className="space-y-3">
            <div className="flex flex-wrap items-center gap-3 justify-between">
              <div className="text-xs text-muted min-w-0 truncate">Subject: <span className="text-ink font-medium">{pv.subject}</span></div>
              <div className="flex gap-2"><Segmented size="sm" value={dark} onChange={setDark} options={[{ value: "light", label: "Light" }, { value: "dark", label: "Dark" }]} /><Segmented size="sm" value={width} onChange={setWidth} options={[{ value: "desktop", label: "Desktop" }, { value: "phone", label: "Phone" }]} /></div>
            </div>
            <iframe title={`Preview of ${open?.label}`} sandbox="allow-same-origin" src={src} className="w-full rounded-lg border border-line bg-white mx-auto block" style={{ height: 560, maxWidth: width === "phone" ? 390 : "100%" }} />
            <details className="text-xs"><summary className="cursor-pointer text-muted">Plain-text version (what clients without HTML show)</summary><pre className="mt-2 whitespace-pre-wrap rounded-lg border border-line bg-surface2 p-3 text-xs leading-relaxed">{pv.text}</pre></details>
          </div>
        ) : <p className="text-sm text-muted">Loading…</p>}
      </Modal>
    </Card>
  );
}
