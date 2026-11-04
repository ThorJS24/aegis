import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import { GuidedDemo } from "../components/GuidedDemo";
import { PresenceBar } from "../components/Presence";
import { ToastProvider } from "../components/ui";

const json = (body: unknown) => Promise.resolve(new Response(JSON.stringify(body), { status: 200, headers: { "content-type": "application/json" } }));
const wrap = (ui: React.ReactNode) => render(<MemoryRouter><QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}><ToastProvider>{ui}</ToastProvider></QueryClientProvider></MemoryRouter>);
afterEach(() => vi.unstubAllGlobals());

describe("PresenceBar", () => {
  it("renders nothing when nobody else is here", () => {
    const { container } = render(<PresenceBar others={[]} />);
    expect(container).toBeEmptyDOMElement();
  });
  it("warns that a save would be refused when someone is editing, and names viewers separately", () => {
    render(<PresenceBar others={[{ username: "ravi", editing: 1 }, { username: "asha", editing: 0 }]} />);
    const bar = screen.getByRole("status");
    expect(bar).toHaveTextContent("ravi is editing this right now");
    expect(bar).toHaveTextContent("the second save is refused");
    expect(bar).toHaveTextContent("asha has this open");
  });
});

describe("GuidedDemo", () => {
  const steps = [
    { key: "mail", title: "A phishing e-mail arrives", status: "done", text: "A look-alike domain mails a staff member.", link: "/siem", at: 1 },
    { key: "phish", title: "The click and the login are connected", status: "running", text: "", link: "", at: null },
    { key: "exfil", title: "A large download follows", status: "waiting", text: "", link: "", at: null },
  ];
  it("shows each step with what really happened and a link to look at it", async () => {
    vi.stubGlobal("fetch", vi.fn(() => json({ id: 1, running: true, steps })));
    wrap(<GuidedDemo open onClose={() => {}} canRun />);
    const list = await screen.findByRole("list", { name: "Demo steps" });
    expect(list.querySelectorAll("li")).toHaveLength(3);
    expect(list).toHaveTextContent("A look-alike domain mails a staff member.");
    expect(screen.getByRole("link", { name: /Look at it/ })).toHaveAttribute("href", "/siem");
    expect(screen.queryByRole("button", { name: /Start the demo|Run it again/ })).toBeNull(); // not while it is running
  });
  it("lets a viewer watch but not start it", async () => {
    vi.stubGlobal("fetch", vi.fn(() => json({ id: 0, running: false, steps: [] })));
    wrap(<GuidedDemo open onClose={() => {}} canRun={false} />);
    expect(await screen.findByRole("button", { name: "Start the demo" })).toBeDisabled();
    expect(screen.getByText(/can run it; you can watch/)).toBeInTheDocument();
  });
});
