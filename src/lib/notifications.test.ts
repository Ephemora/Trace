import { afterEach, describe, expect, it } from "vitest";
import { setCurrentLang, translate } from "./i18n";
import {
  notifKindLabel,
  parseAffectsBody,
  parseAssetHitTitle,
  parseDegraded,
  parseScanStats,
  parseScanTitle,
  renderNotification,
} from "./notifications";

const t = translate;

afterEach(() => setCurrentLang("en"));

describe("pattern recognizers (engine formats from core/src/scan.rs)", () => {
  it("parses scan finished / incomplete titles", () => {
    expect(parseScanTitle("Scan finished · my-app")).toEqual({ status: "finished", name: "my-app" });
    expect(parseScanTitle("Scan incomplete · my-app")).toEqual({ status: "incomplete", name: "my-app" });
    expect(parseScanTitle("Scan finished my-app")).toBeNull();
    expect(parseScanTitle("Some other title")).toBeNull();
  });

  it("parses the scan stats body", () => {
    expect(parseScanStats("12 components · 3 findings (1 new, 2 resolved, 0 verified)"))
      .toEqual({ c: 12, f: 3, n: 1, r: 2, v: 0 });
    expect(parseScanStats("12 components · 3 findings")).toBeNull();
  });

  it("parses the degraded-engines body", () => {
    expect(parseDegraded("2 engine(s) degraded: osv, trivy")).toEqual({ n: "2", list: "osv, trivy" });
    expect(parseDegraded("all good")).toBeNull();
  });

  it("parses the asset-hit title and body", () => {
    expect(parseAssetHitTitle("CVE-2024-0001 — high in my-app"))
      .toEqual({ id: "CVE-2024-0001", sev: "high", project: "my-app" });
    expect(parseAssetHitTitle("CVE-2024-0001 — high my-app")).toBeNull();
    expect(parseAffectsBody("Affects lodash 4.17.20 · found by osv"))
      .toEqual({ comp: "lodash 4.17.20", engine: "osv" });
    expect(parseAffectsBody("Affects lodash")).toBeNull();
  });
});

describe("renderNotification (K2)", () => {
  it("renders scan notifications through i18n templates (EN)", () => {
    const r = renderNotification(
      { kind: "scan", title: "Scan finished · my-app", body: "12 components · 3 findings (1 new, 2 resolved, 0 verified)" },
      t,
    );
    expect(r.title).toBe("Scan finished · my-app");
    expect(r.body).toBe("12 components · 3 findings (1 new, 2 resolved, 0 verified)");
  });

  it("renders the same notification in German", () => {
    setCurrentLang("de");
    const r = renderNotification(
      { kind: "scan", title: "Scan finished · my-app", body: "12 components · 3 findings (1 new, 2 resolved, 0 verified)" },
      t,
    );
    expect(r.title).toBe("Scan abgeschlossen · my-app");
    expect(r.body).toBe("12 Komponenten · 3 Findings (1 neu, 2 behoben, 0 verifiziert)");
  });

  it("renders the same notification in Japanese", () => {
    setCurrentLang("ja");
    const r = renderNotification(
      { kind: "scan", title: "Scan incomplete · my-app", body: "2 engine(s) degraded: osv, trivy" },
      t,
    );
    expect(r.title).toBe("スキャン未完了 · my-app");
    expect(r.body).toBe("2 のエンジンが劣化: osv, trivy");
  });

  it("renders asset hits with a translated severity", () => {
    setCurrentLang("de");
    const r = renderNotification(
      { kind: "asset_critical", title: "CVE-2024-0001 — critical in my-app", body: "Affects lodash 4.17.20 · found by osv" },
      t,
    );
    expect(r.title).toBe("CVE-2024-0001 — Kritisch in my-app");
    expect(r.body).toBe("Betroffen: lodash 4.17.20 · erkannt von osv");
  });

  it("passes unknown kinds and unmatched strings through untouched", () => {
    const r = renderNotification(
      { kind: "new_cve", title: "CVE-2024-9999: some upstream title", body: "External feed summary" },
      t,
    );
    expect(r.title).toBe("CVE-2024-9999: some upstream title");
    expect(r.body).toBe("External feed summary");
    const scan = renderNotification({ kind: "scan", title: "Future engine format", body: "???" }, t);
    expect(scan.title).toBe("Future engine format");
    expect(scan.body).toBe("???");
  });
});

describe("notifKindLabel (K2: the raw \"scan\" kind gets a label)", () => {
  it("labels known kinds and translates scan", () => {
    expect(notifKindLabel("asset_critical", t)).toBe("Critical asset hit");
    expect(notifKindLabel("asset_hit", t)).toBe("Asset hit");
    expect(notifKindLabel("watchlist", t)).toBe("Watchlist match");
    expect(notifKindLabel("scan", t)).toBe("Scan");
    setCurrentLang("ja");
    expect(notifKindLabel("scan", t)).toBe("スキャン");
  });

  it("passes unknown kinds through as-is", () => {
    expect(notifKindLabel("new_cve", t)).toBe("new_cve");
  });
});
