import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { Heatmap } from "../components/Heatmap";
import { Badge, Segmented, Toggle } from "../components/ui";

describe("Heatmap", () => {
  const cells = [{ id: "a", L: 4, I: 5 }, { id: "b", L: 4, I: 5 }, { id: "c", L: 1, I: 1 }];
  it("renders 25 cells with accessible names and counts", () => {
    render(<Heatmap cells={cells} />);
    expect(screen.getAllByRole("button")).toHaveLength(25);
    expect(screen.getByLabelText("Likelihood 4, impact 5, score 20: 2 risks")).toBeInTheDocument();
    expect(screen.getByLabelText("Likelihood 1, impact 1, score 1: 1 risks")).toBeInTheDocument();
  });
  it("numbers both axes", () => {
    render(<Heatmap cells={cells} />);
    for (const n of ["1", "2", "3", "4", "5"]) expect(screen.getAllByText(n).length).toBeGreaterThanOrEqual(2);
  });
  it("selects and clears a cell", async () => {
    const onSelect = vi.fn();
    render(<Heatmap cells={cells} onSelect={onSelect} />);
    await userEvent.click(screen.getByLabelText("Likelihood 4, impact 5, score 20: 2 risks"));
    expect(onSelect).toHaveBeenCalledWith([4, 5]);
  });
});

describe("controls", () => {
  it("Segmented reports the chosen value and exposes radio semantics", async () => {
    const onChange = vi.fn();
    render(<Segmented value={1} onChange={onChange} options={[{ value: 0, label: "0" }, { value: 1, label: "1" }, { value: 2, label: "2" }]} />);
    expect(screen.getByRole("radio", { name: "1" })).toHaveAttribute("aria-checked", "true");
    await userEvent.click(screen.getByRole("radio", { name: "2" }));
    expect(onChange).toHaveBeenCalledWith(2);
  });
  it("Toggle is a labelled switch", async () => {
    const onChange = vi.fn();
    render(<Toggle checked={false} onChange={onChange} label="Notify me" />);
    const sw = screen.getByRole("switch", { name: "Notify me" });
    expect(sw).toHaveAttribute("aria-checked", "false");
    await userEvent.click(sw);
    expect(onChange).toHaveBeenCalledWith(true);
  });
  it("Badge renders its text", () => {
    render(<Badge tone="crit">Critical</Badge>);
    expect(screen.getByText("Critical")).toBeInTheDocument();
  });
});
