import { Bell, BellOff, CheckCheck, Trash2 } from "lucide-react";
import { Link } from "react-router";
import { ago } from "../lib/format";
import { clearNotes, markAllRead, markRead, useNotes } from "../lib/notifications";
import { Button, cx, Drawer } from "./ui";

/** The bell: a count of what happened while you were elsewhere, and a panel that lists it. */
export function NotificationBell({ onOpen }: { onOpen: () => void }) {
  const { unread } = useNotes();
  return (
    <button type="button" onClick={onOpen} className="relative size-9 grid place-items-center rounded-lg hover:bg-surface2 text-muted hover:text-ink" aria-label={unread ? `Notifications, ${unread} unread` : "Notifications"} title="Notifications">
      <Bell size={17} />
      {unread > 0 && <span key={unread} aria-hidden className="badge-pop absolute top-1 right-1 min-w-4 h-4 px-1 rounded-full bg-surface border border-crit text-[10px] font-bold text-crit grid place-items-center num">{unread > 9 ? "9+" : unread}</span>}
    </button>
  );
}

const DOT = { info: "bg-brand", alert: "bg-crit", ok: "bg-low" } as const;

export function NotificationPanel({ open, onClose }: { open: boolean; onClose: () => void }) {
  const { items, unread } = useNotes();
  return (
    <Drawer open={open} onClose={() => { markAllRead(); onClose(); }} title="Notifications" sub={unread ? `${unread} new` : "Everything is read"} width={420}>
      <div className="flex items-center justify-between gap-2 mb-4">
        <span className="text-xs text-muted">Kept for this browser session.</span>
        <div className="flex gap-1">
          <Button size="sm" variant="ghost" icon={<CheckCheck size={13} />} onClick={markAllRead} disabled={!unread}>Mark all read</Button>
          <Button size="sm" variant="ghost" icon={<Trash2 size={13} />} onClick={clearNotes} disabled={!items.length}>Clear</Button>
        </div>
      </div>
      {items.length === 0 ? (
        <div className="text-center py-14 text-muted"><BellOff size={26} className="mx-auto mb-3" /><p className="text-sm">Nothing yet.</p><p className="text-xs mt-1">Alerts, other people&rsquo;s changes and score movements appear here.</p></div>
      ) : (
        <ul className="divide-y divide-line -mx-1" aria-label="Notifications">
          {items.map((n) => {
            const body = (
              <span className="flex items-start gap-3 w-full">
                <span aria-hidden className={cx("mt-1.5 size-2 rounded-full shrink-0", n.read ? "bg-line" : DOT[n.tone])} />
                <span className="min-w-0 flex-1"><span className={cx("block text-sm", !n.read && "font-medium")}>{n.text}</span><span className="block text-xs text-muted mt-0.5 num">{ago(n.ts / 1000)}</span></span>
              </span>
            );
            return (
              <li key={n.id}>
                {n.link ? <Link to={n.link} onClick={() => { markRead(n.id); onClose(); }} className="flex px-1 py-3 rounded-lg hover:bg-surface2">{body}</Link> : <div className="flex px-1 py-3">{body}</div>}
              </li>
            );
          })}
        </ul>
      )}
    </Drawer>
  );
}
