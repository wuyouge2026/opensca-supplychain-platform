import { describe, it, expect } from "vitest";
import {
  formatScore,
  getLevelFromScore,
  getRiskColor,
  getStatusColor,
  formatDateTime,
  COLORS,
  RISK_COLORS,
  severityLabel,
} from "../utils";
import { Brand } from "../design-tokens";

describe("formatScore", () => {
  it("returns '--' for null", () => {
    expect(formatScore(null)).toBe("--");
  });

  it("returns '--' for undefined", () => {
    expect(formatScore(undefined)).toBe("--");
  });

  it("rounds decimal scores", () => {
    expect(formatScore(85.7)).toBe(86);
  });

  it("handles integer scores", () => {
    expect(formatScore(92)).toBe(92);
  });

  it("handles zero", () => {
    expect(formatScore(0)).toBe(0);
  });
});

describe("getLevelFromScore", () => {
  it("returns 'none' for null", () => {
    expect(getLevelFromScore(null)).toBe("none");
  });

  it("returns 'safe' for score >= 90", () => {
    expect(getLevelFromScore(95)).toBe("safe");
    expect(getLevelFromScore(90)).toBe("safe");
  });

  it("returns 'low' for score 75-89", () => {
    expect(getLevelFromScore(80)).toBe("low");
    expect(getLevelFromScore(75)).toBe("low");
  });

  it("returns 'medium' for score 60-74", () => {
    expect(getLevelFromScore(65)).toBe("medium");
    expect(getLevelFromScore(60)).toBe("medium");
  });

  it("returns 'high' for score 40-59", () => {
    expect(getLevelFromScore(50)).toBe("high");
    expect(getLevelFromScore(40)).toBe("high");
  });

  it("returns 'critical' for score < 40", () => {
    expect(getLevelFromScore(20)).toBe("critical");
    expect(getLevelFromScore(0)).toBe("critical");
  });
});

describe("getRiskColor", () => {
  it("returns known risk color config", () => {
    const critical = getRiskColor("critical");
    expect(critical).toBe(RISK_COLORS.critical);
    // 锁语义而不是锁色值：极危必须用 QAXD 的 danger，这样换色板时不会两边各写一份
    expect(critical.text).toBe(Brand.danger);
  });

  it("falls back to 'none' for unknown levels", () => {
    expect(getRiskColor("unknown")).toBe(RISK_COLORS.none);
  });
});

describe("getStatusColor", () => {
  it("returns known status color config", () => {
    const pending = getStatusColor("pending");
    expect(pending.label).toBe("待处理");
  });

  it("falls back to default for unknown status", () => {
    const fallback = getStatusColor("unknown_status");
    expect(fallback.text).toBe("#999999");
  });
});

describe("formatDateTime", () => {
  it("returns '--' for null/undefined", () => {
    expect(formatDateTime(null)).toBe("--");
    expect(formatDateTime(undefined)).toBe("--");
  });

  it("returns '--' for empty string", () => {
    expect(formatDateTime("")).toBe("--");
  });

  it("formats valid ISO date string", () => {
    const result = formatDateTime("2026-06-14T10:30:00Z");
    expect(result).toBeTruthy();
    expect(result).not.toBe("--");
  });
});

describe("severityLabel", () => {
  it("has Chinese labels for all standard severities", () => {
    expect(severityLabel.critical).toBe("极危");
    expect(severityLabel.high).toBe("高危");
    expect(severityLabel.medium).toBe("中危");
    expect(severityLabel.low).toBe("低危");
    expect(severityLabel.safe).toBe("安全");
  });
});

describe("COLORS", () => {
  it("has basic brand colors defined", () => {
    expect(COLORS.primary).toBe("#2D6BE6");
    expect(COLORS.success).toBe("#339900");
    expect(COLORS.danger).toBe("#FF3333");
  });
});
