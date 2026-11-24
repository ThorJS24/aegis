import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import { SqliPanel } from "../components/SqliPanel";
import { ToastProvider } from "../components/ui";

const kit = {
  id: "login", name: "Sign in without a password", surface: "login", year: "still in the OWASP top ten", summary: "The page pastes the typed name into the query.", how: ["Type a quote"], why: "The page trusts what is typed.",
  signs: ["Usernames with quotes"], examples: ["curl /signin -d \"username=admin' --&password=x\""], defences: ["parameterised", "waf"], code: { vulnerable: "query = \"...\" + username", fixed: "db.execute(sql, (username,))" },
  fields: [{ id: "username", label: "Username", placeholder: "asha.rao" }, { id: "password", label: "Password", placeholder: "anything", secret: true }],
  hints: [{ say: "Check whether it is injectable.", fields: { username: "'", password: "x" } }, { say: "Comment out the password check.", fields: { username: "admin' --", password: "x" } }],
  victim: { sees: ["The page looks normal to everyone else."], data: ["The admin session."], after: [["Minutes", "Someone signs in as the registrar."]] },
  techniques: [{ id: "T1190", name: "Exploit public-facing application" }], detects: [{ id: "sqli_bypass", title: "Signed in through a SQL injection payload" }],
};
const lib = { kits: [kit], defences: { parameterised: { label: "Parameterised queries", text: "Typed text is only data." }, waf: { label: "Firewall", text: "Signature list." } }, wordlist: 9, commands: ["help", "curl"] };
const records = { tables: { users: { columns: ["id", "username", "role"], rows: [[1, "admin", "admin"]] } }, storage: "unsalted MD5", editable: { users: ["username", "role"] } };
const base = { surface: "login", fields: { username: "admin' --", password: "x" }, status: 200, blocked_by: null, params: null, error: null, columns: [], rows: [], found: null, leaked: { rows: 0, tables: [] }, cracked: [], log: ["203.0.113.66 POST /signin 200", "db: SELECT ..."] };
const bypass = { ...base, outcome: "bypassed", sql: "SELECT id FROM users WHERE username = 'admin' --' AND password = 'h'", segments: [{ t: "SELECT id FROM users WHERE username = '", inj: false }, { t: "admin' --", inj: true }, { t: "' AND password = 'h'", inj: false }],
  signed_in: { username: "admin", role: "admin", legitimate: false }, impact: "The page signed the attacker in as admin (admin) without the password ever being checked." };
const fixed = { ...base, outcome: "normal", sql: "SELECT id FROM users WHERE username = ? AND password = ?", segments: [{ t: "SELECT id FROM users WHERE username = ? AND password = ?", inj: false }], params: ["admin' --", "h"], signed_in: null, impact: "Sign-in refused." };
const plan = { kit: "login", name: kit.name, defences: [], succeeded: true, events: 3, seconds: 4, funnel: { requests: 2, blocked: 0, errors: 1, injected: 1, leaked_rows: 0, bypassed: 1 },
  trace: [{ ...bypass, label: "Comment out the password check" }], steps: [] };

const route = (url: string, attempt: unknown) => (url.includes("/try") ? attempt : url.includes("/plan") ? plan : url.includes("/records") ? records : lib);
const reply = (body: unknown) => new Response(JSON.stringify(body), { status: 200 });
const mount = (canAct = true) => render(
  <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
    <ToastProvider><MemoryRouter><SqliPanel canAct={canAct} /></MemoryRouter></ToastProvider>
  </QueryClientProvider>,
);
afterEach(() => vi.restoreAllMocks());

describe("SQL injection mode", () => {
  it("shows the attacker's page and the victim's server side by side, with the typed text marked inside the query", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (url) => reply(route(String(url), bypass)));
    mount();
    const u = userEvent.setup();
    await screen.findByText("The attacker");
    expect(screen.getByText(/The victim's side/)).toBeTruthy();
    await u.click(screen.getByRole("button", { name: "Try it" }));
    expect(await screen.findByText(/Signed in as someone else/)).toBeTruthy(); // the attacker's side
    const mark = screen.getAllByText("admin' --").find((el) => el.className.includes("text-crit")); // the victim's side: what was typed, inside the query
    expect(mark).toBeTruthy();
    expect(screen.getByText(/without the password ever being checked/)).toBeTruthy();
  });

  it("with parameterised queries the same text is sent separately as data and nothing happens", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (url, init) => reply(route(String(url), JSON.parse(String(init?.body ?? "{}")).defences?.includes("parameterised") ? fixed : bypass)));
    mount();
    const u = userEvent.setup();
    await screen.findByText("The attacker");
    await u.click(screen.getByRole("switch", { name: "Parameterised queries" }));
    await u.click(screen.getAllByRole("button", { name: "Try it" })[0]);
    expect(await screen.findByText(/sent separately, as data only/)).toBeTruthy();
    expect(screen.queryByText(/Signed in as someone else/)).toBeNull();
  });

  it("offers to replay the whole attack through the SIEM", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (url) => reply(route(String(url), bypass)));
    mount(true);
    expect(await screen.findByRole("button", { name: /Run it through the SIEM/ })).toBeTruthy();
    expect(screen.getByText("The attack got what it came for.")).toBeTruthy();
  });

  it("needs the analyst role to send anything", async () => {
    const f = vi.spyOn(globalThis, "fetch").mockImplementation(async (url) => reply(route(String(url), bypass)));
    mount(false);
    await screen.findByText("The attacker");
    await waitFor(() => expect(screen.getAllByText(/needs the analyst or administrator role/i).length).toBeGreaterThan(0));
    expect(f.mock.calls.some(([u]) => String(u).includes("/plan"))).toBe(false);
  });

  it("has a terminal: what is typed runs on the server, the victim side follows, and a defence the terminal switches on shows in the toggles", async () => {
    const shell = { lines: [{ t: "Welcome, admin (admin)", tone: "ok" }], last: bypass, defences: ["parameterised"], records: false };
    const f = vi.spyOn(globalThis, "fetch").mockImplementation(async (url) => reply(String(url).includes("/shell") ? shell : route(String(url), bypass)));
    mount();
    const u = userEvent.setup();
    await screen.findByText("The attacker");
    await u.click(screen.getByRole("radio", { name: "Terminal" }));
    await u.type(screen.getByLabelText("Command"), "curl /signin -d \"username=admin' --&password=x\"{Enter}");
    expect(await screen.findByText("Welcome, admin (admin)")).toBeTruthy();
    expect(screen.getAllByText("admin' --").some((el) => el.className.includes("text-crit"))).toBe(true); // the victim's side shows the same request
    await waitFor(() => expect((screen.getByRole("switch", { name: "Parameterised queries" }) as HTMLElement).getAttribute("aria-checked")).toBe("true"));
    expect(JSON.parse(String(f.mock.calls.find(([u2]) => String(u2).includes("/shell"))?.[1]?.body)).line).toContain("curl /signin");
  });

  it("lets the person edit the victim's records", async () => {
    const f = vi.spyOn(globalThis, "fetch").mockImplementation(async (url) => reply(route(String(url), bypass)));
    mount();
    const u = userEvent.setup();
    await u.click(await screen.findByRole("button", { name: /Change role for row 1/ }));
    const box = screen.getByLabelText("role for row 1");
    await u.clear(box);
    await u.type(box, "staff{Enter}");
    await waitFor(() => expect(f.mock.calls.some(([u2, i]) => String(u2).includes("/records/edit") && String(i?.body).includes('"value":"staff"'))).toBe(true));
  });
});
