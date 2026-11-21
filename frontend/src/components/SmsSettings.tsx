import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { MessageSquare, Send } from "lucide-react";
import { useState } from "react";
import { get, post, put } from "../lib/api";
import { ago } from "../lib/format";
import { PhoneField, type PhoneReading, useRegions } from "./PhoneField";
import { Badge, Button, Card, CardHeader, Input, Label, Select, Textarea, useToast } from "./ui";

interface Cfg {
  provider: string; default_region: string; ready: boolean; telegram_token_set: boolean; callmebot_key_set: boolean; twilio_sid: string; twilio_token_set: boolean; twilio_from: string;
  http_url: string; http_method: string; http_body: string; http_headers: string; http_key_set: boolean;
}
interface Resp { config: Cfg; demo_inbox: { id: number; created: number; to_number: string; body: string }[] }

const ROUTES: { id: string; label: string; help: string }[] = [
  { id: "demo", label: "Demo inbox (no message is sent)", help: "Nothing leaves this server. Each code appears in the inbox below, so the whole sign-in can be shown without any account anywhere. Not for real use: anyone who can read the inbox can read the codes." },
  { id: "telegram", label: "Telegram bot (free)", help: "In Telegram, message @BotFather, send /newbot and paste the token it gives you. Each person then goes to Settings, Sign-in and security and presses Connect Telegram: a one-time link opens the bot, they press Start, and that chat is tied to their account. No phone number has to match. The bot then also shows sign-in approvals (with number matching), lists and ends sessions, and has a few switches, through /menu." },
  { id: "callmebot", label: "WhatsApp through CallMeBot (free)", help: "Free for personal use. Register your own number at callmebot.com to get an API key. It delivers only to numbers registered with it, so it suits a demo on your own phone, not a whole organisation." },
  { id: "twilio", label: "Twilio SMS (trial)", help: "Real SMS. A trial account has credit but can only text numbers you have verified in the Twilio console first, and each message carries a trial prefix. For other numbers, and for India, you need a paid account and registered sender names." },
  { id: "http", label: "Any other provider with a web API", help: "Fill in the address, an optional body and optional headers. Use {to} (digits with the country code), {plus} (the same with a plus), {local} (the last ten digits), {text} and {key}. TextBelt: address https://textbelt.com/text, body phone={to}&message={text}&key={key}, key textbelt: one free message a day, mostly US and Canada. Fast2SMS (India): GET, address https://www.fast2sms.com/dev/bulkV2?authorization={key}&route=q&message={text}&numbers={local}. MSG91: POST, a JSON body, and the header authkey: {key}. A body that starts with { is sent as JSON." },
];

/** Administrator: how phone codes get to a phone. The route is chosen once for the whole organisation, and its secrets are sealed and never shown again. */
export function SmsSettings() {
  const qc = useQueryClient();
  const toast = useToast();
  const { data } = useQuery({ queryKey: ["sms-config"], queryFn: () => get<Resp>("/api/auth/mfa/sms/config") });
  const [draft, setDraft] = useState<Record<string, string>>({});
  const [test, setTest] = useState("");
  const [testRegion, setTestRegion] = useState("");
  const [testReading, setTestReading] = useState<PhoneReading | null>(null);
  const { list: countries } = useRegions();
  const cfg = data?.config;
  const val = (k: keyof Cfg) => draft[k] ?? (typeof cfg?.[k] === "string" ? (cfg[k] as string) : "");
  const provider = val("provider") || "demo";
  const err = (e: unknown) => toast((e as Error).message, "error");
  const save = useMutation({ mutationFn: () => put("/api/auth/mfa/sms/config", { ...draft, provider }), onSuccess: () => { setDraft({}); qc.invalidateQueries({ queryKey: ["sms-config"] }); qc.invalidateQueries({ queryKey: ["mfa-methods"] }); toast("Saved.", "ok"); }, onError: err });
  const send = useMutation({ mutationFn: () => post("/api/auth/mfa/sms/test", { phone: test, region: testRegion }), onSuccess: () => { qc.invalidateQueries({ queryKey: ["sms-config"] }); toast(provider === "demo" ? "Test message added to the demo inbox." : "Test message sent.", "ok"); }, onError: err });
  if (!cfg) return null;
  const set = (k: string) => (e: { target: { value: string } }) => setDraft((d) => ({ ...d, [k]: e.target.value }));
  const secret = (k: keyof Cfg, label: string, id: string) => (
    <div><Label htmlFor={id}>{label}</Label><Input id={id} type="password" autoComplete="off" value={draft[k] ?? ""} onChange={set(k)} placeholder={cfg[k] ? "Saved. Leave empty to keep it." : ""} /></div>
  );
  const route = ROUTES.find((r) => r.id === provider) ?? ROUTES[0];

  return (
    <Card>
      <CardHeader title="Phone codes" icon={<MessageSquare size={16} />} sub="How a six-digit code reaches a person's phone. Pick the route that fits what you have; each person then adds and confirms their own number under Settings, Sign-in methods."
        action={<Badge tone={cfg.ready ? "low" : "neutral"} dot>{cfg.ready ? "Ready" : "Not set up"}</Badge>} />
      <div className="px-5 pb-5 space-y-4 max-w-2xl">
        <div><Label htmlFor="sms-route">Delivery route</Label>
          <Select id="sms-route" value={provider} onChange={set("provider")}>{ROUTES.map((r) => <option key={r.id} value={r.id}>{r.label}</option>)}</Select>
          <p className="text-xs text-muted mt-1.5 leading-relaxed">{route.help}</p></div>
        <div><Label htmlFor="sms-country" hint="used when someone types a number with no country code">Default country</Label>
          <Select id="sms-country" value={val("default_region") || "IN"} onChange={set("default_region")} className="max-w-xs">{countries.map((r) => <option key={r.region} value={r.region}>{r.name} (+{r.code})</option>)}</Select></div>
        {provider === "telegram" && secret("telegram_token_set", "Bot token", "sms-tg")}
        {provider === "callmebot" && secret("callmebot_key_set", "CallMeBot API key", "sms-cb")}
        {provider === "twilio" && (
          <div className="grid sm:grid-cols-2 gap-3">
            <div><Label htmlFor="sms-sid">Account SID</Label><Input id="sms-sid" value={val("twilio_sid")} onChange={set("twilio_sid")} autoComplete="off" /></div>
            <div><Label htmlFor="sms-from">Your Twilio number</Label><Input id="sms-from" value={val("twilio_from")} onChange={set("twilio_from")} placeholder="+15005550006" autoComplete="off" /></div>
            <div className="sm:col-span-2">{secret("twilio_token_set", "Auth token", "sms-tok")}</div>
          </div>
        )}
        {provider === "http" && (
          <div className="grid sm:grid-cols-[1fr_7rem] gap-3">
            <div><Label htmlFor="sms-url">Address (https)</Label><Input id="sms-url" value={val("http_url")} onChange={set("http_url")} placeholder="https://textbelt.com/text" autoComplete="off" /></div>
            <div><Label htmlFor="sms-m">Method</Label><Select id="sms-m" value={val("http_method") || "POST"} onChange={set("http_method")}><option>POST</option><option>GET</option></Select></div>
            <div className="sm:col-span-2"><Label htmlFor="sms-body">Body</Label><Input id="sms-body" className="font-mono text-xs" value={val("http_body")} onChange={set("http_body")} autoComplete="off" /></div>
            <div className="sm:col-span-2"><Label htmlFor="sms-hdr" hint="one per line, like Name: value">Headers (optional)</Label><Textarea id="sms-hdr" rows={2} className="font-mono text-xs min-h-0" value={val("http_headers")} onChange={set("http_headers")} placeholder="authkey: {key}" autoComplete="off" /></div>
            <div className="sm:col-span-2">{secret("http_key_set", "Key", "sms-key")}</div>
          </div>
        )}
        <div className="flex flex-wrap items-center gap-2">
          <Button variant="primary" loading={save.isPending} disabled={Object.keys(draft).length === 0} onClick={() => save.mutate()}>Save</Button>
          <span className="text-xs text-muted">Secrets are sealed in the database and never shown again.</span>
        </div>
        <div className="border-t border-line pt-4">
          <div className="max-w-md space-y-2"><PhoneField id="sms-test" label="Send a test message" value={test} onChange={setTest} region={testRegion} onRegion={setTestRegion} onReading={setTestReading} />
            <Button icon={<Send size={14} />} loading={send.isPending} disabled={!testReading?.valid} onClick={() => send.mutate()}>Send test</Button>
            <p className="text-xs text-muted">Uses the saved settings: save first.</p></div>
        </div>
        {cfg.provider === "demo" && (
          <div className="border-t border-line pt-4">
            <div className="text-xs font-medium text-muted mb-2">Demo inbox: the last messages that would have been sent</div>
            {data?.demo_inbox.length ? (
              <ul className="space-y-2">{data.demo_inbox.map((m) => <li key={m.id} className="rounded-lg bg-surface2 px-3 py-2 text-sm"><div className="text-xs text-muted num">to {m.to_number} · {ago(m.created)}</div><div className="font-mono text-[13px] mt-0.5 break-words">{m.body}</div></li>)}</ul>
            ) : <p className="text-sm text-muted">Empty. A code shows up here when someone asks for one.</p>}
          </div>
        )}
      </div>
    </Card>
  );
}
