import { act, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { NotificationBell, NotificationPanel } from "../components/NotificationCentre";
import { ErrorBoundary, SessionBanner } from "../components/Safety";
import { addNote, clearNotes, linkForTopics, markAllRead, useNotes } from "../lib/notifications";
import { documentTitle, pageTitle } from "../lib/titles";

beforeEach(() => { sessionStorage.clear(); act(() => clearNotes()); });
afterEach(() => vi.useRealTimers());

describe("page titles", () => {
  it("names the page from the address, using the most specific match", () => {
    expect(pageTitle("/")).toBe("Overview");
    expect(pageTitle("/legal")).toBe("Legal advisor");
    expect(pageTitle("/legal/review")).toBe("Counsel review");
    expect(pageTitle("/incidents/12")).toBe("Incidents");
    expect(pageTitle("/framework/selfchecks")).toBe("Self-checks");
    expect(pageTitle("/somewhere/else")).toBe("Aegis");
  });
  it("puts the unread count in the tab title, capped at 9+", () => {
    expect(documentTitle("/siem", 0)).toBe("SIEM · Aegis");
    expect(documentTitle("/siem", 3)).toBe("(3) SIEM · Aegis");
    expect(documentTitle("/siem", 40)).toBe("(9+) SIEM · Aegis");
  });
});

describe("notification store", () => {
  it("keeps newest first, collapses an identical burst, counts unread and marks read", () => {
    act(() => { addNote({ text: "Asha added a task", tone: "info" }); addNote({ text: "Asha added a task", tone: "info" }); addNote({ text: "Alert: brute force", tone: "alert", link: "/siem" }); });
    let snap: ReturnType<typeof useNotes> | undefined;
    // biome-ignore lint/correctness/noComponentHookFactories: a throwaway probe component for this one test
    const Probe = () => { snap = useNotes(); return null; };
    render(<Probe />);
    expect(snap!.items.map((n) => n.text)).toEqual(["Alert: brute force", "Asha added a task"]);
    expect(snap!.unread).toBe(2);
    act(() => markAllRead());
    expect(snap!.unread).toBe(0);
  });
  it("leads each kind of change to the page where it happened", () => {
    expect(linkForTopics(["incidents", "incident"])).toBe("/incidents");
    expect(linkForTopics(["tasks", "inbox"])).toBe("/framework/tasks");
    expect(linkForTopics(["vendors"])).toBe("/assets");
    expect(linkForTopics(["unknown"])).toBeUndefined();
  });
  it("shows the count on the bell and lists items in the panel", async () => {
    act(() => { addNote({ text: "Ravi updated incident #4", tone: "info", link: "/incidents" }); });
    const bell = render(<NotificationBell onOpen={() => {}} />);
    expect(screen.getByRole("button", { name: "Notifications, 1 unread" })).toBeInTheDocument();
    bell.unmount();
    render(<MemoryRouter><NotificationPanel open onClose={() => {}} /></MemoryRouter>);
    const list = await screen.findByRole("list", { name: "Notifications" });
    expect(list).toHaveTextContent("Ravi updated incident #4");
    expect(screen.getByRole("link", { name: /Ravi updated incident #4/ })).toHaveAttribute("href", "/incidents");
    await userEvent.click(screen.getByRole("button", { name: /Clear/ }));
    expect(await screen.findByText("Nothing yet.")).toBeInTheDocument();
  });
});

describe("SessionBanner", () => {
  it("stays quiet until the sign-in is about to end, then counts down and offers to sign in again", () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-11-03T10:00:00Z"));
    const ends = Date.now() / 1000 + 400;
    const again = vi.fn();
    render(<SessionBanner endsAt={ends} onSignInAgain={again} />);
    expect(screen.queryByRole("alert")).toBeNull();
    act(() => { vi.advanceTimersByTime(150_000); });
    expect(screen.getByRole("alert")).toHaveTextContent("Your sign-in ends in 4:10");
    act(() => { vi.advanceTimersByTime(300_000); });
    expect(screen.getByRole("alert")).toHaveTextContent("Your sign-in has ended");
    screen.getByRole("button", { name: "Sign in again now" }).click();
    expect(again).toHaveBeenCalled();
  });
  it("renders nothing when the server gave no end time", () => {
    const { container } = render(<SessionBanner onSignInAgain={() => {}} />);
    expect(container).toBeEmptyDOMElement();
  });
});

describe("ErrorBoundary", () => {
  // biome-ignore lint/correctness/noComponentHookFactories: a component that throws on purpose, to test the error boundary
  const Bomb = ({ boom }: { boom: boolean }) => { if (boom) throw new Error("kaput"); return <p>fine</p>; };
  it("replaces a crashed page with a way out, and recovers when the page changes", () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    const { rerender } = render(<ErrorBoundary resetKey="/a"><Bomb boom /></ErrorBoundary>);
    expect(screen.getByRole("alert")).toHaveTextContent("This page hit a problem");
    expect(screen.getByRole("button", { name: "Reload the page" })).toBeInTheDocument();
    rerender(<ErrorBoundary resetKey="/b"><Bomb boom={false} /></ErrorBoundary>);
    expect(screen.getByText("fine")).toBeInTheDocument();
  });
});
