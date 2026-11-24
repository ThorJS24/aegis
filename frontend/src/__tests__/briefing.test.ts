import { describe, expect, it } from "vitest";
import { change, deltas, type PV, type Sections } from "../lib/briefing";

const pv = (v: number | null, band: PV["band"] = null): PV => ({ v, band });

describe("briefing comparison", () => {
  it("treats more of a good thing as better and less of a bad thing as better", () => {
    expect(change(pv(60), pv(50)).verdict).toBe("better");
    expect(change(pv(40), pv(50)).verdict).toBe("worse");
    expect(change(pv(10), pv(20), true).verdict).toBe("better"); // click rate falling
    expect(change(pv(30), pv(20), true).verdict).toBe("worse");
    expect(change(pv(50), pv(50)).verdict).toBe("same");
  });
  it("compares bands when figures are hidden, and says nothing when one side is missing", () => {
    expect(change(pv(null, "strong"), pv(null, "moderate")).verdict).toBe("better");
    expect(change(pv(null, "needs work"), pv(null, "moderate")).moved).toEqual(["moderate", "needs work"]);
    expect(change(pv(null, "strong"), pv(null, "strong")).verdict).toBe("same");
    expect(change(pv(50), pv(null, null)).verdict).toBe("unknown");
    expect(change(undefined, pv(50)).verdict).toBe("unknown");
  });
  it("lists only figures present in both moments", () => {
    const now: Sections = { headline: { posture: pv(70), maturity: { level: 3, name: "x", scale: 5 }, assessed: pv(80) }, legal: { met: pv(50), total: null } };
    const was: Sections = { headline: { posture: pv(60), maturity: { level: 2, name: "x", scale: 5 }, assessed: pv(80) } };
    const d = deltas(now, was);
    expect(d.map((x) => x.label)).toEqual(["Overall posture", "Controls assessed"]);
    expect(d[0].c.pts).toBe(10);
  });
});
