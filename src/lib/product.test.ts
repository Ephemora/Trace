import { describe, expect, it } from "vitest";
import { releaseChannelForTag, releaseChannelForVersion } from "./product";

describe("releaseChannelForVersion", () => {
  it("maps stable versions and beta prereleases", () => {
    expect(releaseChannelForVersion("0.1.1")).toBe("stable");
    expect(releaseChannelForVersion("0.1.1-beta.1")).toBe("beta");
  });

  it("ignores hyphens in build metadata", () => {
    expect(releaseChannelForVersion("0.1.1+build-123")).toBe("stable");
    expect(releaseChannelForVersion("0.1.1-beta.1+build-123")).toBe("beta");
  });

  it("rejects invalid semantic versions", () => {
    for (const version of ["", "0.1", "v0.1.1", "0.1.1-", "0.1.1+", "0.1.1 beta"]) {
      expect(() => releaseChannelForVersion(version)).toThrow(`Invalid semantic version: ${version}`);
    }
  });
});

describe("releaseChannelForTag", () => {
  it("maps stable tags and beta prerelease tags", () => {
    expect(releaseChannelForTag("v0.1.1")).toBe("stable");
    expect(releaseChannelForTag("v0.1.1-beta.1")).toBe("beta");
  });

  it("ignores hyphens in build metadata", () => {
    expect(releaseChannelForTag("v0.1.1+build-123")).toBe("stable");
    expect(releaseChannelForTag("v0.1.1-beta.1+build-123")).toBe("beta");
  });

  it("rejects invalid release tags", () => {
    for (const tag of ["", "0.1.1", "v0.1", "V0.1.1", "v0.1.1-", "v0.1.1+", "v0.1.1 beta"]) {
      expect(() => releaseChannelForTag(tag)).toThrow(`Invalid release tag: ${tag}`);
    }
  });
});
