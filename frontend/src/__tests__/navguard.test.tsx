import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { AskHost } from "../components/AskConfirm";
import { NavGuard, useUnsavedGuard } from "../components/Safety";

function Page({ dirty }: { dirty: boolean }) {
  useUnsavedGuard(dirty);
  return <a href="/risks">Risks</a>;
}

describe("leaving a page with unsaved edits", () => {
  it("lets a link through when nothing is unsaved", async () => {
    const go = vi.fn();
    render(<><NavGuard go={go} /><Page dirty={false} /><AskHost /></>);
    const a = screen.getByText("Risks");
    a.addEventListener("click", (e) => e.preventDefault());  // keep jsdom from trying to navigate
    await userEvent.click(a);
    expect(screen.queryByText("Leave without saving?")).toBeNull();
    expect(go).not.toHaveBeenCalled();
  });
  it("asks first, and only goes on after the person agrees", async () => {
    const go = vi.fn();
    render(<><NavGuard go={go} /><Page dirty /><AskHost /></>);
    await userEvent.click(screen.getByText("Risks"));
    await screen.findByText("Leave without saving?");
    expect(go).not.toHaveBeenCalled();
    await userEvent.click(screen.getByRole("button", { name: "Leave" }));
    await waitFor(() => expect(go).toHaveBeenCalledWith("/risks"));
  });
  it("stays when the person cancels", async () => {
    const go = vi.fn();
    render(<><NavGuard go={go} /><Page dirty /><AskHost /></>);
    await userEvent.click(screen.getByText("Risks"));
    await userEvent.click(await screen.findByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByText("Leave without saving?")).toBeNull());
    expect(go).not.toHaveBeenCalled();
  });
});
