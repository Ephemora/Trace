import { afterEach, describe, expect, it } from "vitest";
import { setCurrentLang, translate } from "./i18n";
import { parseSyncResult, renderSyncResult } from "./syncResults";

const t = translate;

afterEach(() => setCurrentLang("en"));

describe("parseSyncResult (engine formats from core/src/sources/*.rs)", () => {
  it("recognizes the NVD detail incl. the optional partial suffix", () => {
    expect(parseSyncResult("4583 CVEs seen, 404 new feed items (0 after dedup)"))
      .toEqual({ key: "notif.syncNvd", vars: { n: 4583, m: 404, k: 0 }, suffix: undefined });
    expect(parseSyncResult("100 CVEs seen, 5 new feed items (2 after dedup) · partial: timeout"))
      .toEqual({ key: "notif.syncNvd", vars: { n: 100, m: 5, k: 2 }, suffix: "timeout" });
  });

  it("recognizes every other known source format", () => {
    expect(parseSyncResult("12 vendor-tagged advisories seen, 3 feed items")?.key).toBe("notif.syncNvdKeyword");
    expect(parseSyncResult("50 advisories checked against 7 packages, 2 new items")?.key).toBe("notif.syncOsv");
    expect(parseSyncResult("50 advisories scanned, 2 new items")?.key).toBe("notif.syncGhsa");
    expect(parseSyncResult("KEV catalogue 2026.07.01 (1425 entries), 9 new KEV announcements")?.key).toBe("notif.syncKev");
    expect(parseSyncResult("No known CVEs yet")?.key).toBe("notif.syncEpssEmpty");
    expect(parseSyncResult("300 local CVEs scored from the daily dump, 4 EPSS change events")?.key).toBe("notif.syncEpss");
    expect(parseSyncResult("900 records checked, 12 exploit signals")?.key).toBe("notif.syncExploit");
    expect(parseSyncResult("40 components checked, 3 new releases for vulnerable components")?.key).toBe("notif.syncPatch");
    expect(parseSyncResult("40 components checked")?.key).toBe("notif.syncOutdated");
    expect(parseSyncResult("128 old feed items removed")?.key).toBe("notif.syncRetention");
  });

  it("answers null for unknown formats (ok/failed markers, future strings)", () => {
    expect(parseSyncResult("ok")).toBeNull();
    expect(parseSyncResult("failed")).toBeNull();
    expect(parseSyncResult("something else entirely")).toBeNull();
  });
});

describe("renderSyncResult (K8)", () => {
  it("renders the NVD pattern in English", () => {
    expect(renderSyncResult("4583 CVEs seen, 404 new feed items (0 after dedup)", t))
      .toBe("4583 CVEs seen, 404 new feed items (0 after dedup)");
  });

  it("renders the NVD pattern in German and Japanese", () => {
    setCurrentLang("de");
    expect(renderSyncResult("4583 CVEs seen, 404 new feed items (0 after dedup)", t))
      .toBe("4583 CVEs gesehen, 404 neue Feed-Einträge (0 nach Dedup)");
    setCurrentLang("ja");
    expect(renderSyncResult("4583 CVEs seen, 404 new feed items (0 after dedup)", t))
      .toBe("CVE 4583 件を確認、404 件の新規フィード項目（重複排除後 0 件）");
  });

  it("keeps the raw partial suffix after the translated counts", () => {
    setCurrentLang("de");
    expect(renderSyncResult("100 CVEs seen, 5 new feed items (2 after dedup) · partial: timeout", t))
      .toBe("100 CVEs gesehen, 5 neue Feed-Einträge (2 nach Dedup) · timeout");
  });

  it("renders the other patterns per language", () => {
    setCurrentLang("ja");
    expect(renderSyncResult("40 components checked", t)).toBe("40 個のコンポーネントを確認");
    expect(renderSyncResult("No known CVEs yet", t)).toBe("まだ既知の CVE なし");
    setCurrentLang("de");
    expect(renderSyncResult("128 old feed items removed", t)).toBe("128 alte Feed-Einträge entfernt");
  });

  it("passes unmatched strings through untouched", () => {
    expect(renderSyncResult("ok", t)).toBe("ok");
    expect(renderSyncResult("failed", t)).toBe("failed");
    expect(renderSyncResult("future engine format", t)).toBe("future engine format");
  });
});
