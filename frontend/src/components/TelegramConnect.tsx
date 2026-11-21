import { useMutation } from "@tanstack/react-query";
import { Check, Copy, ExternalLink, Send } from "lucide-react";
import { useEffect, useState } from "react";
import { del, get, post, put } from "../lib/api";
import { CodeTimer } from "./CodeTimer";
import type { MethodsState } from "./SignInMethods";
import { Badge, Button, Input, Label, Toggle, useToast } from "./ui";

interface Pairing { url: string; bot: string; code: string; expires: number }

/**
 * Telegram as the phone channel. The person confirms their password and gets a short pairing code. They open the bot and press Start (the code travels with the
 * link), or type the code into the chat if Start does nothing. Either way that chat is tied to this account: no phone number has to match.
 * Once linked, the same bot shows approvals and sessions and has a few settings.
 */
export function TelegramConnect({ m, refresh }: { m: MethodsState; refresh: () => void }) {
  const toast = useToast();
  const err = (e: unknown) => toast((e as Error).message, "error");
  const [pw, setPw] = useState("");
  const [link, setLink] = useState<Pairing | null>(null);
  const linked = m.telegram?.linked;

  const make = useMutation({
    mutationFn: () => post<{ url: string; bot: string; code: string; expires_in: number }>("/api/auth/telegram/link", { password: pw }),
    onSuccess: (r) => { setLink({ url: r.url, bot: r.bot, code: r.code, expires: Date.now() / 1000 + r.expires_in }); setPw(""); },
    onError: err,
  });
  const smsOn = useMutation({ mutationFn: (enabled: boolean) => put("/api/auth/mfa/sms", { enabled }), onSuccess: refresh, onError: err });
  const alerts = useMutation({ mutationFn: (enabled: boolean) => put("/api/auth/telegram/alerts", { enabled }), onSuccess: refresh, onError: err });
  const drop = useMutation({ mutationFn: () => del("/api/auth/telegram"), onSuccess: () => { setLink(null); refresh(); toast("Telegram disconnected.", "ok"); }, onError: err });

  // wait for the chat to be linked, then refresh
  useEffect(() => {
    if (!link || linked) return;
    const t = setInterval(async () => { try { if ((await get<{ linked: boolean }>("/api/auth/telegram/status")).linked) { setLink(null); refresh(); toast("Telegram connected.", "ok"); } } catch { /* try again */ } }, 2000);
    return () => clearInterval(t);
  }, [link, linked, refresh, toast]);

  const copy = (code: string) => { try { navigator.clipboard.writeText(code.replace("-", "")); toast("Code copied.", "ok"); } catch { /* the code is on screen */ } };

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
  if (!link) {
    return (
      <div className="pl-12 space-y-3 max-w-md">
        <div><Label htmlFor="tg-pw" hint="a way into your account needs your password">Your password</Label><Input id="tg-pw" type="password" value={pw} onChange={(e) => setPw(e.target.value)} autoComplete="current-password" /></div>
        <Button size="sm" variant="primary" icon={<Send size={14} />} loading={make.isPending} disabled={!pw} onClick={() => make.mutate()}>Connect Telegram</Button>
      </div>
    );
  }
  return (
    <ol className="pl-12 max-w-md space-y-4 text-sm">
      <li className="flex gap-3"><Step n={1} />
        <div className="space-y-1.5"><div>Open the bot in Telegram</div>
          <a href={link.url} target="_blank" rel="noopener noreferrer"><Button size="sm" variant="primary" icon={<ExternalLink size={13} />} type="button">Open @{link.bot}</Button></a></div></li>
      <li className="flex gap-3"><Step n={2} />
        <div className="space-y-1.5"><div>Press <b>Start</b>. If nothing seems to happen, type this code into the chat:</div>
          <div className="flex items-center gap-2"><span className="font-mono text-xl tracking-[0.25em] px-3 py-1.5 rounded-lg bg-surface2 border border-line select-all">{link.code}</span>
            <Button size="sm" variant="ghost" icon={<Copy size={13} />} type="button" onClick={() => copy(link.code)}>Copy</Button></div></div></li>
      <li className="flex gap-3"><Step n={3} />
        <div className="space-y-1.5 flex-1"><div className="flex items-center gap-2 flex-wrap"><Badge tone="neutral" dot>Waiting for Telegram</Badge><span className="text-xs text-muted">This page updates by itself.</span></div>
          <CodeTimer expires={link.expires} total={600} /></div></li>
      <li><Button size="sm" variant="ghost" type="button" onClick={() => setLink(null)}>Cancel</Button></li>
    </ol>
  );
}

const Step = ({ n }: { n: number }) => <span className="size-6 rounded-full bg-brand/15 text-brand grid place-items-center text-xs font-semibold shrink-0 mt-0.5">{n}</span>;
