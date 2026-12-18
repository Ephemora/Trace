import { describe, expect, it } from "vitest";
import { buildKeyboardNavIndex, navStep, type KeyboardNavInput } from "./keyboardNav";

/**
 * Fixture: project → alpha, beta (direct); alpha → gamma (transitive);
 * hidden-mid (filtered out) → zzz (unreachable from the root).
 */
function fixture(overrides?: Partial<Omit<KeyboardNavInput, "visible">> & { visible?: string[] }): KeyboardNavInput {
  const { visible, ...rest } = overrides ?? {};
  return {
    projectId: "project:p1",
    nodes: [
      { id: "comp:zzz", name: "zzz" },
      { id: "comp:alpha", name: "alpha" },
      { id: "comp:beta", name: "beta" },
      { id: "comp:gamma", name: "gamma" },
      { id: "comp:hidden-mid", name: "aaa" },
    ],
    edges: [
      { source: "project:p1", target: "comp:alpha" },
      { source: "project:p1", target: "comp:beta" },
      { source: "comp:alpha", target: "comp:gamma" },
      { source: "comp:hidden-mid", target: "comp:zzz" },
    ],
    visible: new Set(visible ?? ["comp:alpha", "comp:beta", "comp:gamma", "comp:zzz"]),
    ...rest,
  };
}

describe("buildKeyboardNavIndex — focus order", () => {
  it("orders project first, then depth asc, name asc, id asc", () => {
    const idx = buildKeyboardNavIndex(fixture());
    expect(idx.order).toEqual(["project:p1", "comp:alpha", "comp:beta", "comp:gamma", "comp:zzz"]);
    expect(idx.rank.get("project:p1")).toBe(0);
  });

  it("is deterministic regardless of input array order", () => {
    const a = buildKeyboardNavIndex(fixture());
    const b = buildKeyboardNavIndex(
      fixture({
        nodes: [...fixture().nodes].reverse(),
        edges: [...fixture().edges].reverse(),
      }),
    );
    expect(b.order).toEqual(a.order);
    expect(b.parent.get("comp:gamma")).toBe(a.parent.get("comp:gamma"));
    expect(b.child.get("project:p1")).toBe(a.child.get("project:p1"));
  });

  it("excludes hidden components from the focusable set", () => {
    const idx = buildKeyboardNavIndex(fixture());
    expect(idx.order).not.toContain("comp:hidden-mid");
    expect(idx.rank.has("comp:hidden-mid")).toBe(false);
  });

  it("gives unreachable components maxDepth + 1 (flatten fallback, still deterministic)", () => {
    const idx = buildKeyboardNavIndex(fixture());
    expect(idx.depth.get("comp:alpha")).toBe(1);
    expect(idx.depth.get("comp:gamma")).toBe(2);
    expect(idx.depth.get("comp:zzz")).toBe(3); // max finite depth (2) + 1
    expect(idx.parent.get("comp:zzz")).toBeNull(); // its only depender is hidden
  });

  it("returns an empty index when nothing is visible", () => {
    const idx = buildKeyboardNavIndex(fixture({ visible: [] }));
    expect(idx.order).toEqual([]);
    expect(navStep(idx, null, "next")).toBeNull();
  });

  it("flattens by name when the model has no project root", () => {
    const idx = buildKeyboardNavIndex(
      fixture({ projectId: null, visible: ["comp:beta", "comp:alpha", "comp:gamma"] }),
    );
    expect(idx.order).toEqual(["comp:alpha", "comp:beta", "comp:gamma"]);
  });
});

describe("buildKeyboardNavIndex — hierarchy (up/down)", () => {
  it("maps direct deps to the project parent and the project to null", () => {
    const idx = buildKeyboardNavIndex(fixture());
    expect(idx.parent.get("comp:alpha")).toBe("project:p1");
    expect(idx.parent.get("comp:beta")).toBe("project:p1");
    expect(idx.parent.get("project:p1")).toBeNull();
  });

  it("picks the closest visible depender as parent", () => {
    const idx = buildKeyboardNavIndex(fixture());
    // gamma's only *visible* depender is alpha (depth 1); hidden-mid is not focusable.
    expect(idx.parent.get("comp:gamma")).toBe("comp:alpha");
  });

  it("moves down along the dependency direction and stops at leaves", () => {
    const idx = buildKeyboardNavIndex(fixture());
    expect(idx.child.get("project:p1")).toBe("comp:alpha"); // depth 1, name < beta
    expect(idx.child.get("comp:alpha")).toBe("comp:gamma");
    expect(idx.child.get("comp:gamma")).toBeNull();
    expect(idx.child.get("comp:zzz")).toBeNull();
  });
});

describe("navStep", () => {
  const idx = buildKeyboardNavIndex(fixture());

  it("steps next/prev along the deterministic order", () => {
    expect(navStep(idx, "project:p1", "next")).toBe("comp:alpha");
    expect(navStep(idx, "comp:alpha", "next")).toBe("comp:beta");
    expect(navStep(idx, "comp:alpha", "prev")).toBe("project:p1");
  });

  it("wraps around at both ends", () => {
    expect(navStep(idx, "comp:zzz", "next")).toBe("project:p1");
    expect(navStep(idx, "project:p1", "prev")).toBe("comp:zzz");
  });

  it("jumps with first/last", () => {
    expect(navStep(idx, "comp:gamma", "first")).toBe("project:p1");
    expect(navStep(idx, "project:p1", "last")).toBe("comp:zzz");
  });

  it("recovers from a stale current id (filtered out meanwhile)", () => {
    expect(navStep(idx, "comp:gone", "next")).toBe("project:p1");
    expect(navStep(idx, "comp:gone", "prev")).toBe("comp:zzz");
  });

  it("follows the hierarchy with up/down and stays at the boundary", () => {
    expect(navStep(idx, "comp:beta", "up")).toBe("project:p1");
    expect(navStep(idx, "project:p1", "up")).toBeNull();
    expect(navStep(idx, "project:p1", "down")).toBe("comp:alpha");
    expect(navStep(idx, "comp:gamma", "down")).toBeNull();
  });

  it("wraps a single-node graph onto itself without escaping", () => {
    const single = buildKeyboardNavIndex(
      fixture({ visible: ["comp:alpha"], edges: [{ source: "project:p1", target: "comp:alpha" }] }),
    );
    expect(single.order).toEqual(["project:p1", "comp:alpha"]);
    expect(navStep(single, "comp:alpha", "next")).toBe("project:p1");
    expect(navStep(single, "comp:alpha", "down")).toBeNull();
  });
});

describe("robustness", () => {
  it("terminates on dependency cycles and keeps depth finite", () => {
    const idx = buildKeyboardNavIndex({
      projectId: "project:p1",
      nodes: [
        { id: "comp:a", name: "a" },
        { id: "comp:b", name: "b" },
      ],
      edges: [
        { source: "project:p1", target: "comp:a" },
        { source: "comp:a", target: "comp:b" },
        { source: "comp:b", target: "comp:a" },
      ],
      visible: new Set(["comp:a", "comp:b"]),
    });
    expect(idx.order).toEqual(["project:p1", "comp:a", "comp:b"]);
    expect(idx.depth.get("comp:a")).toBe(1);
    expect(idx.depth.get("comp:b")).toBe(2);
    // Cyclic data: down from b leads back to a (deterministic wrap, up returns).
    expect(idx.child.get("comp:b")).toBe("comp:a");
    expect(navStep(idx, "comp:b", "up")).toBe("comp:a");
  });

  it("ignores edges referencing unknown nodes and self-loops", () => {
    const idx = buildKeyboardNavIndex({
      projectId: "project:p1",
      nodes: [{ id: "comp:a", name: "a" }],
      edges: [
        { source: "comp:a", target: "comp:ghost" },
        { source: "comp:a", target: "comp:a" },
      ],
      visible: new Set(["comp:a"]),
    });
    expect(idx.order).toEqual(["project:p1", "comp:a"]);
    expect(idx.child.get("comp:a")).toBeNull();
  });
});
