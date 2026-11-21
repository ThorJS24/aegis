import { useMutation } from "@tanstack/react-query";
import { Check, ExternalLink, Send } from "lucide-react";
import { useEffect, useState } from "react";
import { del, get, post, put } from "../lib/api";
import type { MethodsState } from "./SignInMethods";
import { Badge, Button, Input, Label, Toggle, useToast } from "./ui";

/**
 * Telegram as the phone channel. Instead of typing a number that has to match one Telegram knows, the person confirms their password, opens a one-time link,
 * presses Start, and that chat is tied to this account. Once linked the same bot shows approvals and sessions and has a few settings.
 */
export function TelegramConnect({ m, refresh }: { m: MethodsState; refresh: () => void }) {
  const toast = useToast();
  const err = (e: unknown) => toast((e as Error).message, "error");
  const [pw, setPw] = useState("");
  const [link, setLink] = useState<{ url: string; bot: string } | null>(null);
  const linked = m.telegram?.linked;

  const make = useMutation({
    mutationFn: () => post<{ url: string; bot: string }>("/api/auth/telegram/link", { password: pw }),
    onSuccess: (r) => { setLink(r); setPw(""); window.open(r.url, "_blank", "noopener"); },
    onError: err,
  });
  const smsOn = useMutation({ mutationFn: (enabled: boolean) => put("/api/auth/mfa/sms", { enabled }), onSuccess: refresh, onError: err });
  const alerts = useMutation({ mutationFn: (enabled: boolean) => put("/api/auth/telegram/alerts", { enabled }), onSuccess: refresh, onError: err });
  const drop = useMutation({ mutationFn: () => del("/api/auth/telegram"), onSuccess: () => { setLink(null); refresh(); toast("Telegram disconnected.", "ok"); }, onError: err });

  // wait for the person to press Start in Telegram, then refresh
  useEffect(() => {
    if (!link || linked) return;
    const t = setInterval(async () => { try { if ((await get<{ linked: boolean }>("/api/auth/telegram/status")).linked) { setLink(null); refresh(); toast("Telegram connected.", "ok"); } } catch { /* try again */ } }, 2000);
    return () => clearInterval(t);
  }, [link, linked, refresh, toast]);

  if (linked) {
    return (
      <div className="pl-12 space-y-3 max-w-md">
        <p className="text-xs text-muted flex items-center gap-1.5"><Check size={13} className="text-low" />Connected{m.telegram.username ? <> as <span className="text-ink font-medium">@{m.telegram.username}</span></> : ""}. In the bot, send <span className="font-mono">/menu</span> for approvals, sessions and settings.</p>
        <label className="flex items-center justify-between gap-3 text-sm"><span>Use Telegram for sign-in codes</span><Toggle checked={m.sms_mfa} onChange={(v) => smsOn.mutate(v)} label="Use Telegram codes" /></label>
        <label className="flex items-center justify-between gap-3 text-sm"><span>Tell me about every new sign-in</span><Toggle checked={m.telegram.alerts} onChange={(v) => alerts.mutate(v)} label="New sign-in alerts" /></label>
        <Button size="sm" variant="ghost" loading={drop.isPending} onClick={() => drop.mutate()}>Disconnect Telegram</Button>
      </div>
    );
  }
  return (
    <div className="pl-12 space-y-3 max-w-md">
      {!link ? (<>
        <div><Label htmlFor="tg-pw" hint="a link into your account needs your password">Your password</Label><Input id="tg-pw" type="password" value={pw} onChange={(e) => setPw(e.target.value)} autoComplete="current-password" /></div>
        <Button size="sm" variant="primary" icon={<Send size={14} />} loading={make.isPending} disabled={!pw} onClick={() => make.mutate()}>Connect Telegram</Button>
      </>) : (
        <div className="space-y-2 text-sm">
          <p className="flex items-center gap-2"><Badge tone="neutral" dot>Waiting</Badge>Press <b>Start</b> in the chat with @{link.bot}. This page updates by itself.</p>
          <a href={link.url} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1.5 text-brand hover:underline text-sm">Open it again <ExternalLink size={13} /></a>
          <p className="text-xs text-muted">The link works once and lasts ten minutes.</p>
        </div>
      )}
    </div>
  );
}
