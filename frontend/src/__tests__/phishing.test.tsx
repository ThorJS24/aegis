import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import { PhishingPanel } from "../components/PhishingPanel";
import { ToastProvider } from "../components/ui";

const kit = {
  id: "harvest", name: "Credential capture page", channel: "E-mail", year: "the most common attack", summary: "A look-alike sign-in page.", how: ["Copy the page"], why: "It looks real.", signs: ["A new domain"],
  defences: ["mfa", "passkeys"], style: "password",
  lure: { kind: "email", from: "IT <helpdesk@co11ege-support.com>", subject: "Password expires", body: ["Dear user,", "Keep my password"], cta: "Keep my password", link: "https://login.co11ege-support.com/signin", flags: [["From", "The domain uses 11 for ll."]] },
  page: { url: "https://login.co11ege-support.com/signin", title: "College sign-in", fields: ["Username", "Password"], button: "Sign in", flags: ["The padlock is there."] },
  captured: [["Username", "student.demo"]], techniques: [{ id: "T1566.002", name: "Spearphishing link" }], detects: [{ id: "cred_harvest", title: "Passwords typed into a look-alike site" }],
};
const lib = { kits: [kit], defences: { mfa: { label: "A second step", text: "A stolen password is not enough." }, passkeys: { label: "Passkeys", text: "Only work on the real site." } }, staff: ["a.kumar", "p.nair", "r.thomas"], domain: "co11ege-support.com", real: "college.edu" };
const plan = { kit: "harvest", name: kit.name, audience: lib.staff, defences: [], stopped_by: [], events: 9, seconds: 12, funnel: { sent: 3, delivered: 3, clicked: 2, submitted: 1, reported: 0, taken: 1, blocked: 0 },
  people: [{ who: "a.kumar", outcome: "taken", detail: "Typed their password." }], steps: [{ t: 0, stage: "The message is delivered", tactic: "Initial Access", technique: "T1566", events: 3 }] };

const reply = (body: unknown) => new Response(JSON.stringify(body), { status: 200 });
const mount = (canAct = true) => render(
  <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
    <ToastProvider><MemoryRouter><PhishingPanel canAct={canAct} /></MemoryRouter></ToastProvider>
  </QueryClientProvider>,
);
afterEach(() => vi.restoreAllMocks());

describe("phishing mode", () => {
  it("walks from the lure to the fake page to what the attacker receives, with nothing to type into", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (url) => reply(String(url).includes("/plan") ? plan : lib));
    mount();
    const u = userEvent.setup();
    await screen.findByText("Password expires");
    await u.click(screen.getByRole("button", { name: "Show me the warning signs" }));
    expect(screen.getByText(/uses 11 for ll/)).toBeTruthy();
    expect(screen.getByText(/It is a drawing|This page is a drawing/i)).toBeTruthy();
    expect(screen.queryAllByRole("textbox").length).toBe(0); // the page cannot take what anyone types
    expect(screen.queryAllByLabelText(/password/i).every((el) => el.tagName !== "INPUT")).toBe(true);
    await u.click(screen.getByRole("button", { name: /Sign in/ }));
    expect(await screen.findByText(/the attacker's side receives/i)).toBeTruthy();
    expect(screen.getAllByText("student.demo").length).toBeGreaterThan(0);
  });

  it("shows what would happen to the people and offers to run it", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (url) => reply(String(url).includes("/plan") ? plan : lib));
    mount(true);
    expect((await screen.findAllByText("Taken over")).length).toBeGreaterThan(1); // the count and the person
    expect(screen.getByRole("button", { name: /Run Credential capture page/ })).toBeTruthy();
  });

  it("does not ask the server to plan for someone who may not", async () => {
    const f = vi.spyOn(globalThis, "fetch").mockImplementation(async () => reply(lib));
    mount(false);
    await screen.findByText("Password expires");
    await waitFor(() => expect(screen.getByText(/needs the analyst or administrator role/i)).toBeTruthy());
    expect(f.mock.calls.some(([u]) => String(u).includes("/plan"))).toBe(false);
  });
});
