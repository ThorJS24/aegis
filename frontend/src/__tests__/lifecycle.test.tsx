import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { CustomiseOverview } from "../components/DashboardLayout";
import { HistoryDrawer } from "../components/RecordHistory";
import { ToastProvider } from "../components/ui";

const json = (body: unknown, headers: Record<string, string> = {}) => Promise.resolve(new Response(JSON.stringify(body), { status: 200, headers: { "content-type": "application/json", ...headers } }));
const wrap = (ui: React.ReactNode) => render(<QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}><ToastProvider>{ui}</ToastProvider></QueryClientProvider>);

afterEach(() => vi.unstubAllGlobals());

describe("HistoryDrawer", () => {
  it("shows who changed which field from what to what, newest first", async () => {
    vi.stubGlobal("fetch", vi.fn(() => json([
      { id: 3, ts: 1_760_000_000, actor: "asha", action: "deleted", changes: {} },
      { id: 2, ts: 1_759_990_000, actor: "ravi", action: "updated", changes: { owner: ["", "asha"], breach_clause: [0, 1], next_review: [null, 1_770_000_000] } },
      { id: 1, ts: 1_759_900_000, actor: "ravi", action: "created", changes: { name: "Acme" } },
    ])));
    wrap(<HistoryDrawer kind="vendor" id={7} title="Acme Hosting" onClose={() => {}} />);
    const list = await screen.findByRole("list", { name: "Change history" });
    const items = list.querySelectorAll("li");
    expect(items).toHaveLength(3);
    expect(items[0]).toHaveTextContent("Moved to trash");
    expect(items[1]).toHaveTextContent("Changed");
    expect(items[1]).toHaveTextContent(/Owner:\s*empty\s*→\s*changed to\s*asha/);
    expect(items[1]).toHaveTextContent(/Breach clause:\s*no\s*→\s*changed to\s*yes/);
    expect(items[1]).not.toHaveTextContent("1770000000"); // dates are shown as dates, not raw numbers
    expect(items[2]).toHaveTextContent("Created");
    expect(fetch).toHaveBeenCalledWith("/api/history/vendor/7", expect.anything());
  });

  it("says so when nothing was recorded", async () => {
    vi.stubGlobal("fetch", vi.fn(() => json([])));
    wrap(<HistoryDrawer kind="task" id={1} title="Patch" onClose={() => {}} />);
    expect(await screen.findByText("No changes recorded yet.")).toBeInTheDocument();
  });
});

describe("CustomiseOverview", () => {
  const widgets = [
    { id: "urgent", title: "Reporting deadline banner", desc: "d" }, { id: "next", title: "Do this next", desc: "d" }, { id: "kpis", title: "Headline figures", desc: "d" },
    { id: "domains", title: "Domains and risks", desc: "d" }, { id: "detections", title: "Detections and roadmap", desc: "d" }, { id: "extras", title: "Operations strip", desc: "d" },
  ];
  const layout = { order: ["urgent", "next", "kpis", "domains", "detections", "extras"], hidden: [] as string[] };

  it("reorders and hides sections, then saves exactly that layout", async () => {
    const calls: { url: string; method?: string; body?: string }[] = [];
    vi.stubGlobal("fetch", vi.fn((url: string, init?: RequestInit) => {
      calls.push({ url, method: init?.method, body: init?.body as string | undefined });
      return json({ layout, source: "default", widgets, role_layouts: null });
    }));
    wrap(<CustomiseOverview open onClose={() => {}} />);
    await userEvent.click(await screen.findByRole("button", { name: "Move Headline figures up" }));
    await userEvent.click(screen.getByRole("switch", { name: "Show Operations strip" }));
    await userEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(calls.some((c) => c.method === "PUT")).toBe(true));
    const put = calls.find((c) => c.method === "PUT")!;
    expect(put.url).toBe("/api/dashboard");
    expect(JSON.parse(put.body!)).toEqual({ order: ["urgent", "kpis", "next", "domains", "detections", "extras"], hidden: ["extras"] });
  });

  it("cannot move the first section up or the last down, and offers the default only after a change of your own", async () => {
    vi.stubGlobal("fetch", vi.fn(() => json({ layout, source: "default", widgets, role_layouts: null })));
    wrap(<CustomiseOverview open onClose={() => {}} />);
    expect(await screen.findByRole("button", { name: "Move Reporting deadline banner up" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Move Operations strip down" })).toBeDisabled();
    expect(screen.getByRole("button", { name: /Use the default/ })).toBeDisabled();
  });
});
