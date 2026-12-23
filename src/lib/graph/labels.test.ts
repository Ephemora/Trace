import { describe, expect, it } from "vitest";
import { badgeText, cveSubLine, labelAnchorOffset, lodBand, placeLabels, shouldLabel, shouldShowCveIds, type LabelCandidate } from "./labels";

const rect = (x0: number, y0: number, w: number, h: number) => ({ x0, y0, x1: x0 + w, y1: y0 + h });
const cand = (id: string, x0: number, y0: number, w = 60, h = 14): LabelCandidate => ({ id, rect: rect(x0, y0, w, h) });
const vp = { w: 800, h: 600 };

describe("lodBand", () => {
  it("matches the review thresholds (far < 30 %, mid 30–70 %, near > 70 %)", () => {
    expect(lodBand(0.1)).toBe("far");
    expect(lodBand(0.29)).toBe("far");
    expect(lodBand(0.3)).toBe("mid");
    expect(lodBand(0.69)).toBe("mid");
    expect(lodBand(0.7)).toBe("near");
    expect(lodBand(2)).toBe("near");
  });
});

describe("placeLabels", () => {
  it("never keeps two overlapping labels — first (highest priority) wins", () => {
    const kept = placeLabels([cand("a", 100, 100), cand("b", 110, 102)], vp);
    expect(kept.has("a")).toBe(true);
    expect(kept.has("b")).toBe(false);
  });

  it("keeps non-overlapping labels", () => {
    const kept = placeLabels([cand("a", 100, 100), cand("b", 200, 100), cand("c", 100, 130)], vp);
    expect(kept).toEqual(new Set(["a", "b", "c"]));
  });

  it("skips labels that are entirely outside the viewport", () => {
    const kept = placeLabels([cand("a", -200, 100), cand("b", 900, 100), cand("c", 100, 700), cand("d", 100, 100)], vp);
    expect(kept).toEqual(new Set(["d"]));
  });

  it("resolves chains greedily in priority order", () => {
    // b overlaps a; c starts clear of a (x=185 > a.x1+gap=182) — a and c survive.
    const kept = placeLabels([cand("a", 100, 100, 80), cand("b", 130, 100, 80), cand("c", 185, 100, 40)], vp);
    expect(kept.has("a")).toBe(true);
    expect(kept.has("b")).toBe(false);
    expect(kept.has("c")).toBe(true);
  });
});

describe("shouldLabel (LOD policy)", () => {
  const hot = { importance: 0.9, severity: "critical", kev: false, vulnCount: 3, direct: false, isProject: false };
  const clean = { importance: 0.05, severity: null, kev: false, vulnCount: 0, direct: false, isProject: false };
  const direct = { ...clean, direct: true };

  it("labels the project at every zoom level", () => {
    expect(shouldLabel({ ...clean, isProject: true }, "far")).toBe(true);
  });

  it("far: only critical/high (or KEV) affected components", () => {
    expect(shouldLabel(hot, "far")).toBe(true);
    expect(shouldLabel({ ...hot, severity: "medium" }, "far")).toBe(false);
    expect(shouldLabel({ ...hot, kev: true, severity: "medium" }, "far")).toBe(true);
    expect(shouldLabel(clean, "far")).toBe(false);
  });

  it("mid: adds direct dependencies", () => {
    expect(shouldLabel(direct, "mid")).toBe(true);
    expect(shouldLabel(clean, "mid")).toBe(false);
  });

  it("near: everything", () => {
    expect(shouldLabel(clean, "near")).toBe(true);
  });
});

describe("CVE id visibility", () => {
  it("shows ids only near or focused", () => {
    expect(shouldShowCveIds("far", false)).toBe(false);
    expect(shouldShowCveIds("mid", false)).toBe(false);
    expect(shouldShowCveIds("near", false)).toBe(true);
    expect(shouldShowCveIds("far", true)).toBe(true);
  });

  it("truncates long id lists with a +n suffix", () => {
    expect(cveSubLine(["CVE-1"])).toBe("CVE-1");
    expect(cveSubLine(["CVE-1", "CVE-2"])).toBe("CVE-1, CVE-2");
    expect(cveSubLine(["CVE-1", "CVE-2", "CVE-3", "CVE-4"])).toBe("CVE-1, CVE-2 +2");
    expect(cveSubLine([])).toBeNull();
  });
});

describe("labelAnchorOffset", () => {
  it("offsets by the projected sphere radius, not a fixed centre offset", () => {
    // radius 10 at distance 500, 558px tall view, fov 45:
    // screen radius = 10 * 279 / (500 * tan(22.5°)) ≈ 13.5px → offset ≈ 18.5.
    const offset = labelAnchorOffset(10, 500, 558, 45);
    expect(offset).toBeCloseTo(18.5, 0);
    expect(offset).toBeGreaterThan(8); // the old fixed x+8 hid the first char
  });

  it("grows when the camera zooms in (distance halves, radius doubles)", () => {
    expect(labelAnchorOffset(10, 250, 558, 45)).toBeCloseTo(2 * labelAnchorOffset(10, 500, 558, 45) - 5, 5);
    expect(labelAnchorOffset(16, 250, 558, 45)).toBeGreaterThan(labelAnchorOffset(4, 250, 558, 45));
  });

  it("degrades to a small gap for degenerate inputs", () => {
    expect(labelAnchorOffset(10, 0, 558, 45)).toBe(7);
    expect(labelAnchorOffset(10, 500, 0, 45)).toBe(7);
  });
});

describe("badgeText", () => {
  it("formats count·score and handles missing score", () => {
    expect(badgeText(3, 9.1)).toBe("3·9.1");
    expect(badgeText(2, null)).toBe("2");
    expect(badgeText(0, 9.9)).toBeNull();
  });
});
