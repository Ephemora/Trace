import { afterEach, describe, expect, it, vi } from "vitest";
import { applyQueryPatch, matchRoute, parseHash, returnTo, withReturn } from "./router";

afterEach(() => vi.unstubAllGlobals());

describe("hash routing", () => {
  it("keeps additional question marks in the query value", () => {
    vi.stubGlobal("window", { location: { hash: "#/feed?q=a?b" } });
    expect(parseHash().query).toEqual({ q: "a?b" });
  });

  it("rejects malformed percent encoding instead of throwing", () => {
    expect(matchRoute("/cves/%", "/cves/:id")).toBeNull();
    expect(matchRoute("/cves/%E0%A4%A", "/cves/:id")).toBeNull();
    expect(matchRoute("/cves/%ZZ", "/cves/:id")).toBeNull();
  });

  it("still decodes valid route parameters", () => {
    expect(matchRoute("/cves/CVE-2024-1234", "/cves/:id")).toEqual({ id: "CVE-2024-1234" });
    expect(matchRoute("/cves/CVE%2F2024", "/cves/:id")).toEqual({ id: "CVE/2024" });
  });
});

describe("applyQueryPatch", () => {
  it("removes explicitly undefined keys while preserving unrelated route state", () => {
    expect(applyQueryPatch({ gv: "all", tab: "graph" }, { gv: undefined })).toEqual({ tab: "graph" });
  });

  it("treats false, null and empty strings as removals", () => {
    expect(applyQueryPatch({ a: "1", b: "2", c: "3" }, { a: false, b: null, c: "" })).toEqual({});
  });

  it("can replace the complete query when requested", () => {
    expect(applyQueryPatch({ gv: "all", tab: "graph" }, { gsel: "comp:a" }, true)).toEqual({ gsel: "comp:a" });
  });

  it("round-trips a list filter through a detail return query", () => {
    const detail = withReturn("/findings/f1", { status: "open,in_progress", severity: "high" });
    const query = Object.fromEntries(new URLSearchParams(detail.split("?")[1]));
    expect(returnTo("/findings", query)).toBe("/findings?status=open%2Cin_progress&severity=high");
  });

  it("rejects external return targets", () => {
    expect(returnTo("/findings", { return: "https://example.com" })).toBe("/findings");
    expect(returnTo("/findings", { return: "?next=https://example.com#bad" })).toBe("/findings");
  });
});
