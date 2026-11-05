import { closestCorners, DndContext, DragOverlay, KeyboardSensor, PointerSensor, useDraggable, useDroppable, useSensor, useSensors, type DragEndEvent, type DragStartEvent } from "@dnd-kit/core";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { CalendarClock, GripVertical, Plus, Trash2 } from "lucide-react";
import { HistoryButton, HistoryDrawer } from "../components/RecordHistory";
import { useEffect, useState } from "react";
import { useSearchParams } from "react-router";
import { Badge, Button, Card, cx, Input, Label, Modal, PageHeader, Select, Skeleton, Textarea, useToast } from "../components/ui";
import { del, patch, post } from "../lib/api";
import { useTasks } from "../lib/queries";
import type { Me, Task } from "../lib/types";

const COLS: { key: Task["status"]; title: string; hint: string }[] = [
  { key: "todo", title: "To do", hint: "Not started" }, { key: "doing", title: "In progress", hint: "Someone is on it" },
  { key: "blocked", title: "Blocked", hint: "Waiting on something" }, { key: "done", title: "Done", hint: "Finished" },
];
const PRI = ["", "Low", "Medium", "High"];
const dueLabel = (t: Task) => (t.due ? new Date(t.due * 1000).toLocaleDateString([], { day: "numeric", month: "short" }) : "No date");

function Card_({ t, canAct, isAdmin, onStatus, onDelete, onHistory, overlay }: { t: Task; canAct: boolean; isAdmin: boolean; onStatus: (s: Task["status"]) => void; onDelete: () => void; onHistory?: () => void; overlay?: boolean }) {
  const { attributes, listeners, setNodeRef, isDragging } = useDraggable({ id: t.id, disabled: !canAct });
  return (
    <div ref={overlay ? undefined : setNodeRef} className={cx("rounded-xl border border-line bg-surface p-3.5", isDragging && "opacity-40", overlay && "shadow-lg rotate-1")}>
      <div className="flex items-start gap-2">
        {canAct && <button aria-label={`Drag ${t.title}`} className="mt-0.5 text-muted cursor-grab touch-none" {...listeners} {...attributes}><GripVertical size={15} /></button>}
        <div className="min-w-0 flex-1">
          <div className="text-sm font-medium leading-snug">{t.title}</div>
          {t.detail && <p className="text-xs text-muted mt-1 line-clamp-2">{t.detail}</p>}
          <div className="flex flex-wrap items-center gap-1.5 mt-2.5">
            <Badge tone={t.priority === 3 ? "crit" : t.priority === 2 ? "med" : "neutral"}>{PRI[t.priority]}</Badge>
            <Badge tone={t.overdue ? "crit" : "neutral"}><CalendarClock size={11} />{dueLabel(t)}{t.overdue ? " · overdue" : ""}</Badge>
            {t.owner && <Badge>{t.owner}</Badge>}{t.source_kind === "control" && <Badge tone="brand">{t.source_id}</Badge>}{t.source_kind === "cve" && <Badge tone="high">{t.source_id}</Badge>}
          </div>
        </div>
      </div>
      {canAct && !overlay && (
        <div className="flex items-center gap-2 mt-3 pt-2.5 border-t border-line">
          <Select value={t.status} onChange={(e) => onStatus(e.target.value as Task["status"])} className="h-7 text-xs flex-1" aria-label={`Status of ${t.title}`}>{COLS.map((c) => <option key={c.key} value={c.key}>{c.title}</option>)}</Select>
          {onHistory && <HistoryButton name={t.title} onClick={onHistory} />}
          {isAdmin && <button type="button" onClick={onDelete} aria-label={`Delete ${t.title}`} className="size-7 grid place-items-center rounded-lg text-muted hover:text-crit hover:bg-crit/10"><Trash2 size={13} /></button>}
        </div>
      )}
    </div>
  );
}

function Column({ col, items, children }: { col: (typeof COLS)[number]; items: Task[]; children: React.ReactNode }) {
  const { setNodeRef, isOver } = useDroppable({ id: col.key });
  return (
    <section ref={setNodeRef} aria-label={col.title} className={cx("rounded-2xl bg-surface2/60 border p-3 min-h-64 transition-colors", isOver ? "border-brand" : "border-line")}>
      <div className="flex items-center justify-between px-1.5 pb-3"><div><h3 className="text-sm font-semibold">{col.title}</h3><p className="text-xs text-muted">{col.hint}</p></div><span className="text-xs text-muted num">{items.length}</span></div>
      <div className="space-y-2.5">{children}</div>
    </section>
  );
}

export default function Tasks({ me }: { me: Me }) {
  const { data: tasks, isLoading } = useTasks();
  const qc = useQueryClient();
  const toast = useToast();
  const canAct = me.role !== "viewer";
  const [open, setOpen] = useState(false);
  const [params, setParams] = useSearchParams();
  useEffect(() => { if (params.get("new") && canAct) { setOpen(true); setParams({}, { replace: true }); } }, [params, canAct, setParams]);
  const [f, setF] = useState({ title: "", detail: "", owner: "", priority: 2, due: "" });
  const [drag, setDrag] = useState<Task | null>(null);
  const sensors = useSensors(useSensor(PointerSensor, { activationConstraint: { distance: 6 } }), useSensor(KeyboardSensor));

  const update = useMutation({
    mutationFn: ({ id, status }: { id: number; status: Task["status"] }) => patch(`/api/tasks/${id}`, { status }),
    onMutate: async ({ id, status }) => {
      await qc.cancelQueries({ queryKey: ["tasks"] });
      const prev = qc.getQueryData<Task[]>(["tasks"]);
      qc.setQueryData<Task[]>(["tasks"], (s) => s?.map((t) => (t.id === id ? { ...t, status, overdue: status !== "done" && t.overdue } : t)));
      return { prev };
    },
    onError: (e, _v, ctx) => { qc.setQueryData(["tasks"], ctx?.prev); toast((e as Error).message, "error"); },
    onSettled: () => qc.invalidateQueries({ queryKey: ["tasks"] }),
  });
  const add = useMutation({
    mutationFn: () => post("/api/tasks", { title: f.title, detail: f.detail, owner: f.owner, priority: f.priority, due: f.due ? new Date(f.due).getTime() / 1000 : null }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["tasks"] }); setOpen(false); setF({ title: "", detail: "", owner: "", priority: 2, due: "" }); toast("Task added", "ok"); },
    onError: (e) => toast((e as Error).message, "error"),
  });
  const [hist, setHist] = useState<Task | null>(null);
  const restore = useMutation({ mutationFn: (id: number) => post(`/api/trash/task/${id}/restore`), onSuccess: () => { qc.invalidateQueries({ queryKey: ["tasks"] }); toast("Task restored", "ok"); }, onError: (e) => toast((e as Error).message, "error") });
  const remove = useMutation({
    mutationFn: (t: Task) => del(`/api/tasks/${t.id}`),
    onSuccess: (_r, t) => { qc.invalidateQueries({ queryKey: ["tasks"] }); toast(`“${t.title}” moved to the trash`, "ok", { label: "Undo", onClick: () => restore.mutate(t.id) }); },
    onError: (e) => toast((e as Error).message, "error"),
  });

  const onEnd = (e: DragEndEvent) => {
    setDrag(null);
    const t = tasks?.find((x) => x.id === e.active.id);
    const to = e.over?.id as Task["status"] | undefined;
    if (t && to && COLS.some((c) => c.key === to) && t.status !== to) update.mutate({ id: t.id, status: to });
  };
  const onStart = (e: DragStartEvent) => setDrag(tasks?.find((t) => t.id === e.active.id) ?? null);

  const open_ = tasks?.filter((t) => t.status !== "done").length ?? 0, overdue = tasks?.filter((t) => t.overdue).length ?? 0, done = tasks?.filter((t) => t.status === "done").length ?? 0;
  return (
    <div className="space-y-6">
      <PageHeader title="Remediation board" sub="Turn the roadmap, vulnerabilities and incident findings into owned, dated work. Drag cards between columns, or use the status menu on each card."
        actions={canAct && <Button variant="primary" icon={<Plus size={15} />} onClick={() => setOpen(true)}>New task</Button>} />
      <div className="grid grid-cols-3 gap-4 max-w-xl">
        {([["Open", open_, ""], ["Overdue", overdue, overdue ? "text-crit" : ""], ["Done", done, "text-low"]] as const).map(([k, v, c]) => <Card key={k} className="p-4"><div className="text-xs text-muted">{k}</div><div className={cx("text-2xl font-semibold num mt-1", c)}>{v}</div></Card>)}
      </div>
      {isLoading ? <div className="grid md:grid-cols-4 gap-4">{[0, 1, 2, 3].map((i) => <Skeleton key={i} className="h-72" />)}</div> : (
        <DndContext sensors={sensors} collisionDetection={closestCorners} onDragStart={onStart} onDragEnd={onEnd} onDragCancel={() => setDrag(null)}>
          <div className="grid md:grid-cols-2 xl:grid-cols-4 gap-4 items-start">
            {COLS.map((c) => {
              const items = (tasks ?? []).filter((t) => t.status === c.key);
              return (
                <Column key={c.key} col={c} items={items}>
                  {items.length === 0 && <p className="text-xs text-muted text-center py-8">{c.key === "todo" ? "Add a task, or use “Add to board” on the roadmap." : "Drop a card here."}</p>}
                  {items.map((t) => <Card_ key={t.id} t={t} canAct={canAct} isAdmin={me.role === "admin"} onStatus={(s) => update.mutate({ id: t.id, status: s })} onDelete={() => remove.mutate(t)} onHistory={() => setHist(t)} />)}
                </Column>
              );
            })}
          </div>
          <DragOverlay>{drag ? <Card_ t={drag} canAct isAdmin={false} onStatus={() => {}} onDelete={() => {}} overlay /> : null}</DragOverlay>
        </DndContext>
      )}
      <HistoryDrawer kind="task" id={hist?.id ?? null} title={hist?.title ?? ""} onClose={() => setHist(null)} />
      <Modal open={open} onClose={() => setOpen(false)} title="New task">
        <form onSubmit={(e) => { e.preventDefault(); add.mutate(); }} className="space-y-4">
          <div><Label htmlFor="tt">Title</Label><Input id="tt" value={f.title} onChange={(e) => setF({ ...f, title: e.target.value })} maxLength={140} required autoFocus /></div>
          <div><Label htmlFor="td">Details</Label><Textarea id="td" value={f.detail} onChange={(e) => setF({ ...f, detail: e.target.value })} maxLength={800} /></div>
          <div className="grid grid-cols-3 gap-4">
            <div><Label htmlFor="to">Owner</Label><Input id="to" value={f.owner} onChange={(e) => setF({ ...f, owner: e.target.value })} maxLength={40} /></div>
            <div><Label htmlFor="tp">Priority</Label><Select id="tp" value={f.priority} onChange={(e) => setF({ ...f, priority: Number(e.target.value) })}><option value={1}>Low</option><option value={2}>Medium</option><option value={3}>High</option></Select></div>
            <div><Label htmlFor="tdu">Due</Label><Input id="tdu" type="date" value={f.due} onChange={(e) => setF({ ...f, due: e.target.value })} /></div>
          </div>
          <div className="flex justify-end gap-2 pt-1"><Button type="button" variant="ghost" onClick={() => setOpen(false)}>Cancel</Button><Button type="submit" variant="primary" loading={add.isPending}>Add task</Button></div>
        </form>
      </Modal>
    </div>
  );
}
