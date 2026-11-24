import { useMutation, useQuery } from "@tanstack/react-query";
import { ShieldCheck } from "lucide-react";
import { useState } from "react";
import { useParams } from "react-router";
import { Button, Card, Input, Label } from "../components/ui";
import { get, post } from "../lib/api";
import { explain } from "../lib/errors";
import { dateOnly } from "../lib/format";

/** The page behind an invitation link: no account is needed to open it. The person chooses their own password, so nobody else ever knows it. */
export default function Invite() {
  const { token = "" } = useParams();
  const q = useQuery({ queryKey: ["invite", token], queryFn: () => get<{ username: string; role: string; expires: number }>(`/api/auth/invite/${encodeURIComponent(token)}`), retry: false });
  const [pw, setPw] = useState("");
  const [again, setAgain] = useState("");
  const accept = useMutation({ mutationFn: () => post<{ username: string }>("/api/auth/invite/accept", { token, password: pw }) });
  const mismatch = again.length > 0 && pw !== again;
  return (
    <main className="min-h-screen grid place-items-center p-4 bg-bg">
      <Card className="w-full max-w-md p-6 space-y-5">
        <div className="flex items-center gap-2.5"><span className="size-9 rounded-lg bg-brand/12 text-brand grid place-items-center"><ShieldCheck size={18} /></span><h1 className="text-lg font-semibold">Welcome to Aegis</h1></div>
        {q.isLoading && <p className="text-sm text-muted" aria-busy="true">Checking your invitation…</p>}
        {q.isError && <div role="alert" className="text-sm space-y-3"><p>{explain(q.error).text}</p><a className="text-brand hover:underline" href="/">Go to sign-in</a></div>}
        {q.data && !accept.isSuccess && (
          <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); if (!mismatch && pw) accept.mutate(); }}>
            <p className="text-sm text-muted leading-relaxed">You have been invited as <span className="text-ink font-medium">{q.data.username}</span>. Choose a password to finish. The link works once and ends {dateOnly(q.data.expires)}.</p>
            <div><Label htmlFor="inv-p">Choose a password</Label><Input id="inv-p" type="password" autoComplete="new-password" value={pw} onChange={(e) => setPw(e.target.value)} autoFocus /></div>
            <div><Label htmlFor="inv-p2">Type it again</Label><Input id="inv-p2" type="password" autoComplete="new-password" value={again} onChange={(e) => setAgain(e.target.value)} /></div>
            <p className="text-xs text-muted">Use at least 12 characters. A few ordinary words together is easy to remember and hard to guess. No symbols are required.</p>
            {mismatch && <p role="alert" className="text-xs text-crit">The two passwords are not the same.</p>}
            {accept.isError && <p role="alert" className="text-sm text-crit">{explain(accept.error).text}</p>}
            <Button type="submit" variant="primary" className="w-full" loading={accept.isPending} disabled={!pw || pw !== again}>Set password</Button>
          </form>
        )}
        {accept.isSuccess && <div className="space-y-3 text-sm"><p>Your password is set. You can sign in now as <span className="font-medium">{accept.data.username}</span>.</p><a href="/"><Button variant="primary" className="w-full">Go to sign-in</Button></a></div>}
      </Card>
    </main>
  );
}
