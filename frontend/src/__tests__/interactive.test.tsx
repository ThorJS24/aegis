import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { StatusMix, VulnChart } from "../components/BriefingInteractive";
import type { Sections } from "../lib/briefing";

const exact: NonNullable<Sections["vulnerabilities"]> = {
  inventory: true, band: "needs work", total: { n: 15, label: "15" }, fixed: null, unit: "count",
  levels: [{ level: "high", v: 4, share: 27 }, { level: "medium", v: 6, share: 40 }, { level: "low", v: 5, share: 33 }],
  nodes: [{ name: "Web server", high: 3, medium: 2, low: 1 }, { name: "Database", high: 1, medium: 2, low: 1 }, { name: "IoT gateway", high: 0, medium: 0, low: 2 }, { name: "Learning site", high: 0, medium: 2, low: 1 }],
  top: [{ id: "CVE-2099-0001", level: "high", score: 9.8, node: "Web server", product: "Apache 2.4.49" }, { id: "CVE-2099-0007", level: "high", score: 8.1, node: "Database", product: "MySQL 5.7.30" }, { id: "CVE-2099-0003", level: "medium", score: 5.3, node: "Web server", product: "Apache 2.4.49" }],
};

describe("vulnerability chart", () => {
  it("filters the systems by the level you click, and lists the findings at that level", async () => {
    render(<VulnChart v={exact} view="pie" />);
    const u = userEvent.setup();
    const systems = () => within(screen.getByRole("list", { name: "Systems" }));
    expect(systems().getAllByRole("button").length).toBe(4);
    await u.click(screen.getByRole("button", { name: /High: 4/ })); // the slice itself
    expect(systems().getAllByRole("button").length).toBe(2); // only the systems that carry a high finding
    expect(systems().queryByText("IoT gateway")).toBeNull();
    expect(screen.getByText(/High: 4 findings across 2 systems/)).toBeTruthy();
    expect(screen.getByText("CVE-2099-0001")).toBeTruthy();
    expect(screen.queryByText("CVE-2099-0003")).toBeNull(); // a medium finding is not listed under High
    await u.click(screen.getByRole("button", { name: /High: 4/ }));
    expect(systems().getAllByRole("button").length).toBe(4); // clicking again clears it
  });

  it("works from the keyboard and from the legend, and a system shows its own mix", async () => {
    render(<VulnChart v={exact} view="donut" />);
    const u = userEvent.setup();
    const slice = screen.getAllByRole("button", { name: /Medium: 6/ })[0];
    slice.focus();
    await u.keyboard("{Enter}");
    expect(slice.getAttribute("aria-pressed")).toBe("true");
    await u.click(screen.getByRole("button", { name: /Show everything/ }));
    await u.click(screen.getByRole("button", { name: /Web server/ }));
    expect(screen.getByText(/3 high, 2 medium, 1 low/)).toBeTruthy();
    expect(screen.getAllByText("CVE-2099-0001").length).toBeGreaterThan(0);
  });

  it("draws bars, a grid and a table from the same figures, and says when there is nothing to show", async () => {
    const { rerender } = render(<VulnChart v={exact} view="heat" />);
    expect(screen.getByRole("button", { name: "Web server, high: 3" })).toBeTruthy();
    rerender(<VulnChart v={exact} view="table" />);
    expect(screen.getByRole("columnheader", { name: "Medium" })).toBeTruthy();
    rerender(<VulnChart v={{ inventory: false, band: null, total: { n: 0, label: "0" }, fixed: null }} view="pie" />);
    expect(screen.getByText(/nothing to report/i)).toBeTruthy();
    rerender(<VulnChart v={{ inventory: true, band: "needs work", total: { n: null, label: "6 to 10" }, fixed: null }} view="pie" />);
    expect(screen.getByText("Needs work")).toBeTruthy(); // band only: no counts and no systems are shown
    expect(screen.queryByRole("list", { name: "Systems" })).toBeNull();
  });

  it("shows percentages rather than counts when the page rounds them", () => {
    render(<VulnChart view="bars" v={{ ...exact, unit: "percent", total: { n: null, label: "11 to 20" }, top: undefined, levels: [{ level: "high", v: 25, share: 25 }, { level: "medium", v: 40, share: 40 }, { level: "low", v: 35, share: 35 }], nodes: [{ name: "System 1", high: 15, medium: 10, low: 5 }] }} />);
    expect(screen.getByText("System 1")).toBeTruthy();
    expect(screen.getAllByText(/25%/).length).toBeGreaterThan(0);
    expect(screen.queryByText(/CVE-/)).toBeNull();
  });
});

describe("status pie", () => {
  it("lists which measures fall in the slice you choose", async () => {
    render(<StatusMix items={[{ label: "Network", band: "strong" }, { label: "Cloud", band: "needs work" }, { label: "E-mail", band: "needs work" }, { label: "People", band: "moderate" }]} />);
    const u = userEvent.setup();
    await u.click(screen.getAllByRole("button", { name: /Needs work: 2/ })[0]);
    expect(screen.getByText("Cloud, E-mail")).toBeTruthy();
  });
});
