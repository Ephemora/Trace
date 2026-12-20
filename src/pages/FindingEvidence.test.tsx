import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { I18nProvider, setCurrentLang } from "../lib/i18n";
import type { Finding, VerificationEvidence } from "../lib/types";

vi.mock("../pages/GraphView", () => ({ GraphView: () => null }));

import { EvidenceCard } from "./Finding";

function makeEvidence(scans: string[], beforeFixOk: boolean | null = false, afterFixOk: boolean | null = false): VerificationEvidence {
  return {
    finding_id: "f1",
    raw_vid: "CVE-1",
    before_version: "1.0.0",
    after_version: "2.0.0",
    before_fix_ok: beforeFixOk,
    after_fix_ok: afterFixOk,
    before_ids: ["before"],
    after_ids: ["after"],
    new_ids: [],
    gone_ids: [],
    scans,
  };
}

function makeFinding(status: Finding["status"]): Finding {
  return { status } as Finding;
}

function renderCard(ev: VerificationEvidence, f: Finding): string {
  return renderToStaticMarkup(createElement(I18nProvider, null, createElement(EvidenceCard, { ev, f })));
}

beforeEach(() => setCurrentLang("en"));

describe("EvidenceCard empty scan evidence", () => {
  it.each(["resolved", "verified"] as const)("shows pending for %s without scans", (status) => {
    const html = renderCard(makeEvidence([]), makeFinding(status));
    expect(html).toContain("Before-state only");
    expect(html).toContain("Not yet measured");
    expect(html).toContain("box quiet");
    expect(html).not.toContain("box ok");
    expect(html).not.toContain("2.0.0");
  });

  it("keeps a non-empty closed-finding scan measured", () => {
    const html = renderCard(makeEvidence(["scan-verify"]), makeFinding("resolved"));
    expect(html).toContain("box ok");
    expect(html).toContain("2.0.0");
    expect(html).not.toContain("Not yet measured");
  });
});

describe("EvidenceCard tri-state fix comparisons", () => {
  it.each(["resolved", "verified"] as const)("treats null fix comparisons as pending for %s", (status) => {
    const html = renderCard(makeEvidence(["scan-verify"], null, null), makeFinding(status));
    expect(html).toContain("The confirmation scan is still pending.");
    expect(html).not.toContain("This finding is verified resolved.");
    expect(html).not.toContain("The scanner still matches this component");
  });

  it("does not turn a one-sided unknown into a definitive verdict", () => {
    const html = renderCard(makeEvidence(["scan-verify"], null, true), makeFinding("verified"));
    expect(html).toContain("The confirmation scan is still pending.");
    expect(html).not.toContain("This finding is verified resolved.");
    expect(html).not.toContain("The scanner still matches this component");
  });

  it("preserves legacy boolean verdicts", () => {
    const stillMatches = renderCard(makeEvidence(["scan-verify", "scan-after"], true, true), makeFinding("open"));
    expect(stillMatches).toContain("The scanner still matches this component");
    expect(stillMatches).not.toContain("The confirmation scan is still pending.");

    const notStillMatches = renderCard(makeEvidence(["scan-verify", "scan-after"], false, false), makeFinding("open"));
    expect(notStillMatches).not.toContain("The scanner still matches this component");
    expect(notStillMatches).not.toContain("The confirmation scan is still pending.");

    const verified = renderCard(makeEvidence(["scan-verify"], true, false), makeFinding("verified"));
    expect(verified).toContain("This finding is verified resolved.");
    expect(verified).not.toContain("The scanner still matches this component");
  });
});
