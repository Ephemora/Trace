import { describe, expect, it } from "vitest";
import { feedItemHref, feedPageParam, hidePatchesParam, hidePatchesQuery, MAX_FEED_PAGE } from "./feedState";

describe("feed URL state", () => {
  it("accepts positive safe page numbers and defaults malformed values", () => {
    expect(feedPageParam(undefined)).toBe(1);
    expect(feedPageParam("2")).toBe(2);
    expect(feedPageParam("0")).toBe(1);
    expect(feedPageParam("-2")).toBe(1);
    expect(feedPageParam("1.5")).toBe(1);
    expect(feedPageParam("not-a-number")).toBe(1);
    expect(feedPageParam(String(MAX_FEED_PAGE + 1))).toBe(1);
    expect(feedPageParam("999999999999999999999999")).toBe(1);
  });

  it("keeps filters, page and item in a copyable row link", () => {
    expect(feedItemHref("feed-1", { page: "3", range: "30d", severity: "high", q: "a?b" })).toBe(
      "/feed?page=3&range=30d&severity=high&q=a%3Fb&item=feed-1",
    );
  });

  it("replaces an older item without dropping the list context", () => {
    expect(feedItemHref("new-id", { item: "old-id", page: "2" })).toBe("/feed?page=2&item=new-id");
  });

  it("keeps explicit hide_patches=true/false independent of the recipient fallback", () => {
    expect(hidePatchesParam("true", false)).toBe(true);
    expect(hidePatchesParam("false", true)).toBe(false);
    expect(hidePatchesParam("1", false)).toBe(true);
    expect(hidePatchesParam("0", true)).toBe(false);
    expect(hidePatchesParam(undefined, false)).toBe(false);
    expect(hidePatchesQuery(true)).toBe("true");
    expect(hidePatchesQuery(false)).toBe("false");
    expect(feedItemHref("feed-1", { hide_patches: "true" })).toBe("/feed?hide_patches=true&item=feed-1");
    expect(feedItemHref("feed-1", { hide_patches: "false" })).toBe("/feed?hide_patches=false&item=feed-1");
  });
});
