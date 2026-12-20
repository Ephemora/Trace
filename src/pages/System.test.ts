import { describe, expect, it } from "vitest";
import { normalizeSystemTab } from "./System";

describe("system tab deep links", () => {
  it("keeps known tabs and falls back to engine for missing or invalid values", () => {
    expect(normalizeSystemTab("sources")).toBe("sources");
    expect(normalizeSystemTab("tools")).toBe("tools");
    expect(normalizeSystemTab(undefined)).toBe("engine");
    expect(normalizeSystemTab("bogus")).toBe("engine");
    expect(normalizeSystemTab("")).toBe("engine");
  });
});
