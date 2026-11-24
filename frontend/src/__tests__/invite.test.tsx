import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import Invite from "../pages/Invite";

const reply = (status: number, body: unknown) => new Response(JSON.stringify(body), { status });
const page = () => render(
  <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
    <MemoryRouter initialEntries={["/invite/inv_abc"]}><Routes><Route path="/invite/:token" element={<Invite />} /></Routes></MemoryRouter>
  </QueryClientProvider>,
);

afterEach(() => vi.restoreAllMocks());

describe("invitation page", () => {
  it("says so when the link is not valid", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(reply(404, { detail: "This invitation link is not valid or has expired." }));
    page();
    expect(await screen.findByText(/not valid or has expired/i)).toBeTruthy();
  });

  it("lets the person choose a password, and only when both entries match", async () => {
    const f = vi.spyOn(globalThis, "fetch").mockImplementation(async (url) =>
      String(url).includes("/accept") ? reply(200, { ok: true, username: "priya" }) : reply(200, { username: "priya", role: "viewer", expires: Date.now() / 1000 + 86400 }));
    page();
    const u = userEvent.setup();
    await u.type(await screen.findByLabelText("Choose a password"), "a long passphrase of mine");
    await u.type(screen.getByLabelText("Type it again"), "something else entirely");
    expect(screen.getByText(/not the same/i)).toBeTruthy();
    expect((screen.getByRole("button", { name: "Set password" }) as HTMLButtonElement).disabled).toBe(true);
    await u.clear(screen.getByLabelText("Type it again"));
    await u.type(screen.getByLabelText("Type it again"), "a long passphrase of mine");
    await u.click(screen.getByRole("button", { name: "Set password" }));
    await waitFor(() => expect(screen.getByText(/password is set/i)).toBeTruthy());
    expect(f.mock.calls.some(([url, init]) => String(url).includes("/accept") && String(init?.body).includes("a long passphrase of mine"))).toBe(true);
  });
});
