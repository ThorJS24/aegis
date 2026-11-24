import { act, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AskHost, ask } from "../components/AskConfirm";
import { ApiError, api, setSessionLostHandler, statusText } from "../lib/api";
import { explain } from "../lib/errors";

const reply = (status: number, body: unknown, headers: Record<string, string> = {}) =>
  new Response(typeof body === "string" ? body : JSON.stringify(body), { status, headers });

afterEach(() => { vi.restoreAllMocks(); setSessionLostHandler(() => {}); });

describe("api errors", () => {
  it("uses the server's message when it sends one", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(reply(409, { detail: "Someone else changed this." }));
    await expect(api("/x")).rejects.toMatchObject({ status: 409, message: "Someone else changed this." });
  });
  it("says something useful when the body is an HTML error page or empty", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(reply(502, "<html>Bad gateway</html>"));
    await expect(api("/x")).rejects.toMatchObject({ status: 502, message: statusText(502) });
    vi.spyOn(globalThis, "fetch").mockResolvedValue(reply(500, ""));
    await expect(api("/x")).rejects.toMatchObject({ status: 500 });
  });
  it("turns a network failure into a status 0 error that says what to do", async () => {
    vi.spyOn(globalThis, "fetch").mockRejectedValue(new TypeError("Failed to fetch"));
    const e = (await api("/x").catch((x) => x)) as ApiError;
    expect(e.status).toBe(0);
    expect(explain(e).kind).toBe("offline");
  });
  it("reads Retry-After and puts the wait in the words", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(reply(429, { detail: "Too many requests" }, { "Retry-After": "30" }));
    const e = (await api("/x").catch((x) => x)) as ApiError;
    expect(e.retryAfter).toBe(30);
    expect(explain(e)).toMatchObject({ kind: "limit", text: expect.stringContaining("30 seconds") });
  });
  it("tells the app when the sign-in has gone, but not when a password was merely wrong", async () => {
    const lost = vi.fn();
    setSessionLostHandler(lost);
    vi.spyOn(globalThis, "fetch").mockResolvedValue(reply(401, { detail: "That password is not right." }));
    await api("/x").catch(() => {});
    expect(lost).not.toHaveBeenCalled();
    vi.spyOn(globalThis, "fetch").mockResolvedValue(reply(401, { detail: "Not authenticated" }));
    await api("/x").catch(() => {});
    expect(lost).toHaveBeenCalledTimes(1);
  });
  it("joins validation messages from a 422", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(reply(422, { detail: [{ msg: "name is required" }, { msg: "too short" }] }));
    await expect(api("/x")).rejects.toMatchObject({ message: "name is required, too short" });
  });
});

describe("ask", () => {
  it("resolves true on the action and false on cancel", async () => {
    render(<AskHost />);
    let p!: Promise<boolean>;
    act(() => { p = ask("Delete the thing?", { action: "Delete" }); });
    await screen.findByText("Delete the thing?");
    await userEvent.click(screen.getByRole("button", { name: "Delete" }));
    await expect(p).resolves.toBe(true);
    act(() => { p = ask("Again?", { action: "Go" }); });
    await screen.findByText("Again?");
    await userEvent.click(screen.getByRole("button", { name: "Cancel" }));
    await expect(p).resolves.toBe(false);
    await waitFor(() => expect(screen.queryByText("Again?")).toBeNull());
  });
});
