import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ago, cap, countdown, sevBand, utc } from "../lib/format";

describe("countdown", () => {
  it("counts down to a future deadline", () => {
    const c = countdown(1000 + 5 * 3600 + 59 * 60 + 56, 1000);
    expect(c.text).toBe("05:59:56");
    expect(c.overdue).toBe(false);
  });
  it("flags and signs an overdue deadline", () => {
    const c = countdown(1000, 1000 + 90);
    expect(c.text).toBe("-00:01:30");
    expect(c.overdue).toBe(true);
  });
  it("handles the 72 hour DPDP window", () => {
    expect(countdown(72 * 3600, 0).text).toBe("72:00:00");
  });
});

describe("ago", () => {
  beforeEach(() => { vi.useFakeTimers(); vi.setSystemTime(new Date("2026-11-02T12:00:00Z")); });
  afterEach(() => vi.useRealTimers());
  const now = new Date("2026-11-02T12:00:00Z").getTime() / 1000;
  it("describes recent and older times", () => {
    expect(ago(now - 2)).toBe("just now");
    expect(ago(now - 30)).toBe("30s ago");
    expect(ago(now - 600)).toBe("10m ago");
    expect(ago(now - 7200)).toBe("2h ago");
    expect(ago(now - 3 * 86400)).toBe("3d ago");
  });
});

describe("helpers", () => {
  it("maps severities to bands", () => {
    expect([0, 1, 2, 3, 4].map(sevBand)).toEqual(["low", "low", "medium", "high", "critical"]);
  });
  it("capitalises and de-snakes", () => { expect(cap("false_positive")).toBe("False positive"); });
  it("formats UTC for hover titles", () => { expect(utc(0)).toBe("1970-01-01 00:00:00 UTC"); });
});
