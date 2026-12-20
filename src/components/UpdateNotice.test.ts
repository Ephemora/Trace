import { describe, expect, it } from "vitest";
import { isNewerVersion, manifestForUpdateResult } from "./UpdateNotice";

describe("update card result mapping", () => {
  it("keeps only a newer update manifest", () => {
    const manifest = { version: "0.2.0", url: "https://example.com/download" };
    expect(manifestForUpdateResult({ state: "update", manifest })).toEqual(manifest);
    expect(manifestForUpdateResult({ state: "current" })).toBeNull();
    expect(manifestForUpdateResult({ state: "unavailable" })).toBeNull();
    expect(manifestForUpdateResult({ state: "update" })).toBeNull();
  });
});

describe("isNewerVersion", () => {
  it("orders beta prereleases and stable releases semantically", () => {
    expect(isNewerVersion("0.1.1-beta.1", "0.1.0")).toBe(true);
    expect(isNewerVersion("0.1.1", "0.1.1-beta.1")).toBe(true);
    expect(isNewerVersion("0.1.1-beta.2", "0.1.1-beta.1")).toBe(true);
    expect(isNewerVersion("0.1.1-beta.10", "0.1.1-beta.2")).toBe(true);
  });

  it("does not report equal versions or build metadata as updates", () => {
    expect(isNewerVersion("0.1.1-beta.1", "0.1.1-beta.1")).toBe(false);
    expect(isNewerVersion("0.1.1-beta.1+build.2", "0.1.1-beta.1+build.1")).toBe(false);
    expect(isNewerVersion("0.1.1-beta.1", "0.1.1")).toBe(false);
  });

  it("rejects invalid versions", () => {
    expect(isNewerVersion("not-a-version", "0.1.0")).toBe(false);
    expect(isNewerVersion("0.1.1", "not-a-version")).toBe(false);
  });
});
