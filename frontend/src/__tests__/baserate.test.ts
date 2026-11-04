import { describe, expect, it } from "vitest";
import { count, outcome } from "../lib/baserate";

describe("what a detector does at a real share of attacks", () => {
  it("is Bayes' rule on recall and false-positive rate", () => {
    const o = outcome(0.5, 0.01, 100, 10_000); // 100 attacks, 9,900 harmless
    expect(o.attacks).toBeCloseTo(100);
    expect(o.caught).toBeCloseTo(50);
    expect(o.falseAlerts).toBeCloseTo(99);
    expect(o.precision).toBeCloseTo(50 / 149, 5);
  });
  it("collapses precision when attacks are rare, even for a model that looks accurate on its test set", () => {
    const testSet = outcome(0.7257, 0.0324, 1.3, 1000); // about the NSL-KDD test mix: most rows are attacks
    const real = outcome(0.7257, 0.0324, 10_000, 1_000_000);
    expect(testSet.precision).toBeGreaterThan(0.9);
    expect(real.precision).toBeLessThan(0.01);
    expect(real.falseAlerts).toBeGreaterThan(30_000);
  });
  it("misses exactly what recall says it misses", () => {
    const o = outcome(0.4132, 0.0044, 1000, 100_000);
    expect(o.missed).toBeCloseTo(o.attacks * (1 - 0.4132));
  });
  it("has no alerts and no division by zero when nothing fires", () => {
    const o = outcome(0, 0, 100, 1000);
    expect(o.alerts).toBe(0);
    expect(o.precision).toBe(0);
  });
  it("formats small counts without rounding them up to one", () => {
    expect(count(0.7)).toBe("0.7");
    expect(count(0.01)).toBe("under 0.1");
    expect(count(32_400)).toBe("32,400");
  });
});
