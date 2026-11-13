import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ShieldAlert } from "lucide-react";
import { get, post } from "../lib/api";
import { Button, Modal, useToast } from "./ui";

interface Req { id: string; ip: string; device: string; created: number; expires_in: number; options: number[] }

/** On a device that is already signed in: someone is trying to sign in as you and has been shown a number. Choose the same number, or say it was not you. */
export function PushApproval({ enabled }: { enabled: boolean }) {
  const qc = useQueryClient();
  const toast = useToast();
  const { data } = useQuery({ queryKey: ["push-pending"], enabled, refetchInterval: () => (document.visibilityState === "visible" ? 4000 : false), queryFn: () => get<{ requests: Req[] }>("/api/auth/push/pending") });
  const answer = useMutation({
    mutationFn: (v: { id: string; number: number | null }) => post<{ result: string }>(`/api/auth/push/${v.id}/answer`, { number: v.number }),
    onSuccess: (r, v) => { toast(r.result === "approved" ? "Sign-in approved." : v.number === null ? "Refused. If this was not you, change your password." : "That was not the number shown, so the sign-in was refused.", r.result === "approved" ? "ok" : "info"); qc.invalidateQueries({ queryKey: ["push-pending"] }); },
    onError: (e) => { toast((e as Error).message, "error"); qc.invalidateQueries({ queryKey: ["push-pending"] }); },
  });
  const req = data?.requests[0];
  return (
    <Modal open={!!req} onClose={() => { /* choosing is the only way out: closing must not count as an answer */ }} title="Is this you signing in?" width={420}>
      {req && (
        <div className="space-y-4">
          <div className="flex items-start gap-3 rounded-lg border border-line bg-surface2 px-3 py-3"><ShieldAlert size={18} className="text-high mt-0.5 shrink-0" /><div className="text-sm"><div className="font-medium">{req.device}</div><div className="text-xs text-muted font-mono">{req.ip}</div></div></div>
          <p className="text-sm text-muted leading-relaxed">Someone is signing in to your account and is looking at a number. If it was you, choose the number you see on that screen. If you cannot see one, or did not start this, choose “It was not me”.</p>
          <div className="grid grid-cols-3 gap-2.5">{req.options.map((n) => <Button key={n} size="md" className="h-14 text-2xl font-mono num" disabled={answer.isPending} onClick={() => answer.mutate({ id: req.id, number: n })}>{n}</Button>)}</div>
          <Button variant="danger" className="w-full" disabled={answer.isPending} onClick={() => answer.mutate({ id: req.id, number: null })}>It was not me</Button>
        </div>
      )}
    </Modal>
  );
}
