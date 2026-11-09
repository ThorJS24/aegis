import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { Integrations } from "../components/Integrations";
import { isPublicIp } from "../components/IpReputation";
import { ToastProvider } from "../components/ui";
import type { Service } from "../lib/types";

const base = { facts: [], reported_at: null, provides: ["Something useful"], used_in: ["Somewhere"], limits: "Free.", get_key_url: "https://example.com/key", also_in_environment: false, provider_quota: null, last: null, last_test: null, key_hint: null };
const svc = (o: Partial<Service>): Service => ({ id: "x", name: "X", summary: "Does X.", env: "X_KEY", configured: false, source: null, health: "not_set", usage: { minute_used: 0, minute_limit: 4, day_used: 0, day_limit: null, day_left: null }, ...base, ...o } as Service);

let services: Service[];
const calls: [string, string][] = [];

beforeEach(() => {
  calls.length = 0;
  services = [
    svc({ id: "virustotal", name: "VirusTotal", configured: true, source: "environment", health: "working", key_hint: "...ab12", usage: { minute_used: 1, minute_limit: 4, day_used: 12, day_limit: 500, day_left: 488 }, provider_quota: { limit: 500, used: 12, left: 488, period: "today", from: "VirusTotal" }, facts: ["This hour: 2 of 100 lookups used"], reported_at: Date.now() / 1000, last: { ts: Date.now() / 1000, ok: 1, ms: 1400, kind: "test", detail: "The key works." } }),
    svc({ id: "abusech", name: "abuse.ch (MalwareBazaar)", configured: true, source: "stored", health: "failing", last: { ts: Date.now() / 1000, ok: 0, ms: 900, kind: "test", detail: "abuse.ch answered unknown_auth_key." } }),
    svc({ id: "otx", name: "AlienVault OTX" }),
  ];
  vi.stubGlobal("fetch", vi.fn(async (url: string, init?: RequestInit) => {
    calls.push([init?.method ?? "GET", url]);
    if (init?.method === "POST") return new Response(JSON.stringify({ ok: true, detail: "The key works." }), { status: 200 });
    if (init?.method === "PUT") { services[2] = svc({ id: "otx", name: "AlienVault OTX", configured: true, source: "stored", health: "untested", key_hint: "...wxyz" }); return new Response(JSON.stringify({ services }), { status: 200 }); }
    if (init?.method === "DELETE") { services[1] = svc({ id: "abusech", name: "abuse.ch (MalwareBazaar)" }); return new Response(JSON.stringify({ services }), { status: 200 }); }
    return new Response(JSON.stringify({ services }), { status: 200 });
  }));
});
afterEach(() => vi.unstubAllGlobals());

const page = () => render(<QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}><ToastProvider><Integrations /></ToastProvider></QueryClientProvider>);
const card = (name: string) => screen.getByText(name, { selector: "span, h2, h3, div" }).closest(".card") as HTMLElement;
const openAll = async () => { await screen.findByText("VirusTotal"); await userEvent.click(screen.getByRole("button", { name: "Expand all" })); };

describe("Integrations page", () => {
  it("folds every service to one line with its health and what is left of its allowance", async () => {
    page();
    expect(await screen.findByText("VirusTotal")).toBeInTheDocument();
    expect(screen.getByText("Working")).toBeInTheDocument();
    expect(screen.getByText("Failing")).toBeInTheDocument();
    expect(screen.getByText("No key")).toBeInTheDocument();
    expect(screen.getByText("488 of 500 left today")).toBeInTheDocument();
    expect(screen.getByText("abuse.ch answered unknown_auth_key.")).toBeInTheDocument();
    expect(screen.getByText("Add a free key to turn it on")).toBeInTheDocument();
    expect(screen.queryByText("What it gives Aegis")).toBeNull();
    for (const b of screen.getAllByRole("button", { expanded: false })) expect(b).toHaveAttribute("aria-controls");
  });
  it("opens one service on click and closes it again, and opens or closes them all", async () => {
    page();
    await screen.findByText("VirusTotal");
    await userEvent.click(screen.getByRole("button", { name: /VirusTotal/ }));
    expect(screen.getAllByText("What it gives Aegis")).toHaveLength(1);
    await userEvent.click(screen.getByRole("button", { name: /VirusTotal/ }));
    expect(screen.queryByText("What it gives Aegis")).toBeNull();
    await userEvent.click(screen.getByRole("button", { name: "Expand all" }));
    expect(screen.getAllByText("What it gives Aegis")).toHaveLength(3);
    await userEvent.click(screen.getByRole("button", { name: "Collapse all" }));
    expect(screen.queryByText("What it gives Aegis")).toBeNull();
  });
  it("shows what each service does, its usage and what the service itself reported", async () => {
    page();
    await openAll();
    expect(screen.getByText(/What the service itself reported/)).toBeInTheDocument();
    expect(screen.getByText("This hour: 2 of 100 lookups used")).toBeInTheDocument();
    expect(screen.getAllByText(/abuse.ch answered unknown_auth_key/).length).toBeGreaterThan(0);
    expect(screen.getAllByText("What it gives Aegis").length).toBe(3);
    expect(screen.getByText("2 of 3 have a key", { exact: false })).toBeInTheDocument();
  });
  it("never shows a key, only its last four characters as a hint", async () => {
    page();
    await openAll();
    expect(screen.getByPlaceholderText("In use, ends ...ab12")).toBeInTheDocument();
  });
  it("tests a connection and tells you what came back", async () => {
    page();
    await openAll();
    await userEvent.click(within(card("VirusTotal")).getByRole("button", { name: "Test connection" }));
    await waitFor(() => expect(calls).toContainEqual(["POST", "/api/integrations/virustotal/test"]));
    expect((await screen.findAllByText("The key works.")).length).toBeGreaterThan(0);
  });
  it("cannot test a service that has no key", async () => {
    page();
    await openAll();
    expect(within(card("AlienVault OTX")).getByRole("button", { name: "Test connection" })).toBeDisabled();
  });
  it("adds a key and shows the new state", async () => {
    page();
    await openAll();
    await userEvent.type(screen.getByLabelText("Add the AlienVault OTX key"), "o".repeat(40));
    await userEvent.click(within(card("AlienVault OTX")).getByRole("button", { name: "Save key" }));
    await waitFor(() => expect(calls).toContainEqual(["PUT", "/api/integrations/otx"]));
    expect(await screen.findByText("Not tested yet")).toBeInTheDocument();
  });
  it("asks before removing a saved key, and an environment key has no remove button", async () => {
    page();
    await openAll();
    expect(within(card("VirusTotal")).queryByRole("button", { name: "Remove saved key" })).toBeNull();
    await userEvent.click(within(card("abuse.ch (MalwareBazaar)")).getByRole("button", { name: "Remove saved key" }));
    expect(screen.getByText(/The saved key is deleted/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Remove key" }));
    await waitFor(() => expect(calls).toContainEqual(["DELETE", "/api/integrations/abusech"]));
  });
});

describe("public address check", () => {
  it("accepts public addresses and refuses private and reserved ones", () => {
    for (const ip of ["8.8.8.8", "185.220.101.1", "1.1.1.1"]) expect(isPublicIp(ip), ip).toBe(true);
    for (const ip of ["10.0.0.5", "192.168.1.1", "172.16.0.1", "172.31.255.1", "127.0.0.1", "169.254.1.1", "100.64.0.1", "203.0.113.7", "224.0.0.1", "0.0.0.0", "999.1.1.1", "::1", "", null, undefined]) expect(isPublicIp(ip as string), String(ip)).toBe(false);
    expect(isPublicIp("172.32.0.1")).toBe(true);
  });
});
