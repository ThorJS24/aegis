import { act, renderHook } from "@testing-library/react";
import { beforeEach, describe, expect, it } from "vitest";
import { arrowStep, useArrangement } from "../lib/arrange";

beforeEach(() => localStorage.clear());

describe("remembered arrangement", () => {
  it("starts empty, remembers a move, and gives it back next time", () => {
    const a = renderHook(() => useArrangement("protocol:tcp"));
    expect(a.result.current.arranged).toBe(false);
    act(() => a.result.current.move("fw", 120, 340));
    act(() => a.result.current.setCard({ x: 10, y: -20 }));
    expect(a.result.current.moved.fw).toEqual({ x: 120, y: 340 });
    const b = renderHook(() => useArrangement("protocol:tcp"));  // a fresh visit
    expect(b.result.current.moved.fw).toEqual({ x: 120, y: 340 });
    expect(b.result.current.card).toEqual({ x: 10, y: -20 });
    expect(b.result.current.arranged).toBe(true);
  });
  it("keeps each diagram's own, and a reset forgets it", () => {
    const a = renderHook(({ k }) => useArrangement(k), { initialProps: { k: "lesson:one" } });
    act(() => a.result.current.move("x", 1, 2));
    a.rerender({ k: "lesson:two" });
    expect(a.result.current.arranged).toBe(false);
    a.rerender({ k: "lesson:one" });
    expect(a.result.current.moved.x).toEqual({ x: 1, y: 2 });
    act(() => a.result.current.reset());
    expect(localStorage.getItem("aegis:layout:lesson:one")).toBeNull();
    expect(a.result.current.arranged).toBe(false);
  });
  it("ignores damaged saved data", () => {
    localStorage.setItem("aegis:layout:protocol:bad", "{not json");
    expect(renderHook(() => useArrangement("protocol:bad")).result.current.arranged).toBe(false);
    localStorage.setItem("aegis:layout:protocol:odd", JSON.stringify({ moved: { a: { x: "no", y: 1 }, b: { x: 3, y: 4 } }, card: "bad" }));
    const r = renderHook(() => useArrangement("protocol:odd")).result.current;
    expect(r.moved).toEqual({ b: { x: 3, y: 4 } });
    expect(r.card).toEqual({ x: 0, y: 0 });
  });
  it("works without a key (nothing is stored)", () => {
    const a = renderHook(() => useArrangement(undefined));
    act(() => a.result.current.move("q", 5, 5));
    expect(a.result.current.moved.q).toEqual({ x: 5, y: 5 });
    expect(localStorage.length).toBe(0);
  });
});

describe("arrow keys", () => {
  const key = (k: string, shift = false) => ({ key: k, shiftKey: shift, preventDefault() {} }) as unknown as Parameters<typeof arrowStep>[0];
  it("move by a small step, or a big one with Shift, and ignore other keys", () => {
    expect(arrowStep(key("ArrowRight"))).toEqual({ dx: 8, dy: 0 });
    expect(arrowStep(key("ArrowUp", true))).toEqual({ dx: 0, dy: -32 });
    expect(arrowStep(key("a"))).toBeNull();
  });
});
