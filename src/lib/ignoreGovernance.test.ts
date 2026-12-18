import { describe, expect, it } from "vitest";
import { setCurrentLang, translate, type MessageKey } from "./i18n";
import { shortDate } from "./format";
import { findingIgnoreFrom, ignoreGovernanceText, justificationKey, normalizeJustification, toIgnoreBody, validateIgnoreInput, VEX_JUSTIFICATIONS, type FindingIgnore } from "./ignoreGovernance";

const t = (k: MessageKey, vars?: Record<string, string | number>) => translate(k, vars);

const FULL: FindingIgnore = {
  reason: "Accepted risk — fix scheduled for sprint 34",
  review_by: "2026-12-20",
  expires_at: "2027-01-31",
  ignored_at: "2026-07-01T10:00:00Z",
};

describe("findingIgnoreFrom (graceful against the API contract)", () => {
  it("answers null when the detail has no ignore block — before Nadia-2 merges, or older builds", () => {
    expect(findingIgnoreFrom(undefined)).toBeNull();
    expect(findingIgnoreFrom(null)).toBeNull();
    expect(findingIgnoreFrom({})).toBeNull(); // field absent
    expect(findingIgnoreFrom({ ignore: null })).toBeNull(); // field explicitly null
    expect(findingIgnoreFrom({ ignore: "ignored" })).toBeNull(); // not the promised object
    expect(findingIgnoreFrom({ ignore: 42 })).toBeNull();
  });

  it("reads the full governance block off the detail response", () => {
    const ig = findingIgnoreFrom({ finding: { id: "x" }, ignore: FULL });
    expect(ig).toEqual(FULL);
  });

  it("trims values and drops empty/whitespace/non-string fields instead of rendering them", () => {
    const ig = findingIgnoreFrom({ ignore: { reason: "  duplicate of GHSA-…  ", review_by: "   ", expires_at: 7, ignored_at: "" } });
    expect(ig?.reason).toBe("duplicate of GHSA-…");
    expect(ig?.review_by).toBeNull();
    expect(ig?.expires_at).toBeNull();
    expect(ig?.ignored_at).toBeNull();
  });

  it("yields null when the block carries nothing usable at all", () => {
    expect(findingIgnoreFrom({ ignore: {} })).toBeNull();
    expect(findingIgnoreFrom({ ignore: { reason: "", review_by: null, expires_at: null, ignored_at: null } })).toBeNull();
  });

  it("keeps a block that has only a timestamp (ignored without a reason still has data to show)", () => {
    const ig = findingIgnoreFrom({ ignore: { ignored_at: "2026-07-01T10:00:00Z" } });
    expect(ig?.ignored_at).toBe("2026-07-01T10:00:00Z");
    expect(ig?.reason ?? null).toBeNull();
  });
});

describe("ignoreGovernanceText (the review/expiry line under the reason)", () => {
  it("shows review and expiry dates formatted by the shared date helper, joined like the other meta lines", () => {
    const s = ignoreGovernanceText(t, FULL);
    expect(s).toContain(shortDate("2026-12-20"));
    expect(s).toContain(shortDate("2027-01-31"));
    expect(s).toContain(" · ");
    expect(s).toContain(translate("find.ignore.reviewBy").split("{t}")[0].trim());
    expect(s).toContain(translate("find.ignore.expires").split("{t}")[0].trim());
  });

  it("renders only the dates the record actually carries", () => {
    const onlyReview = ignoreGovernanceText(t, { review_by: "2026-12-20" });
    expect(onlyReview).toContain(shortDate("2026-12-20"));
    expect(onlyReview).not.toContain(translate("find.ignore.expires").split("{t}")[0].trim());
    expect(ignoreGovernanceText(t, { reason: "just a reason" })).toBe("");
    expect(ignoreGovernanceText(t, {})).toBe("");
  });

  it("never crashes on a malformed date — the raw value passes through like in every date helper", () => {
    const s = ignoreGovernanceText(t, { expires_at: "not-a-date" });
    expect(s).toContain("not-a-date");
  });
});

describe("validateIgnoreInput (F2 — mirrors the backend rules of POST /projects/{id}/ignore)", () => {
  const TODAY = new Date("2026-07-01T12:00:00Z");

  it("requires a non-empty reason (stricter than the backend, by design)", () => {
    expect(validateIgnoreInput({ reason: "   ", review_by: "", expires_at: "" }, TODAY)).toEqual({ reason: "required" });
    expect(validateIgnoreInput({ reason: "accepted risk", review_by: "", expires_at: "" }, TODAY)).toEqual({});
  });

  it("accepts real ISO dates and rejects malformed or impossible ones", () => {
    expect(validateIgnoreInput({ reason: "x", review_by: "2026-12-20", expires_at: "" }, TODAY)).toEqual({});
    expect(validateIgnoreInput({ reason: "x", review_by: "20.12.2026", expires_at: "" }, TODAY).review_by).toBe("date");
    expect(validateIgnoreInput({ reason: "x", review_by: "2026-02-30", expires_at: "" }, TODAY).review_by).toBe("date"); // impossible calendar date
  });

  it("requires expires_at to lie in the future (the backend rejects today/past)", () => {
    expect(validateIgnoreInput({ reason: "x", review_by: "", expires_at: "2026-07-01" }, TODAY).expires_at).toBe("future");
    expect(validateIgnoreInput({ reason: "x", review_by: "", expires_at: "2026-06-30" }, TODAY).expires_at).toBe("future");
    expect(validateIgnoreInput({ reason: "x", review_by: "", expires_at: "2026-07-02" }, TODAY)).toEqual({});
  });

  it("compares 'today' in UTC, like the backend (Utc::now().date_naive())", () => {
    // This instant is 2026-06-30 in UTC but already 2026-07-01 at +14:00 — the
    // UTC date (June 30) must decide, so a July 1 expiry is still in the future.
    expect(validateIgnoreInput({ reason: "x", review_by: "", expires_at: "2026-07-01" }, new Date("2026-07-01T00:30:00+14:00"))).toEqual({});
  });
});

describe("toIgnoreBody (F2 — form to endpoint body)", () => {
  it("trims the reason and maps empty optional dates to null", () => {
    expect(toIgnoreBody({ reason: "  duplicate  ", review_by: "", expires_at: "  " })).toEqual({ reason: "duplicate", review_by: null, expires_at: null, justification: null });
    expect(toIgnoreBody({ reason: "r", review_by: "2026-12-20", expires_at: "2027-01-31" })).toEqual({ reason: "r", review_by: "2026-12-20", expires_at: "2027-01-31", justification: null });
  });
});

describe("VEX justification mapping (K4 / Diana#7)", () => {
  it("offers exactly the CycloneDX 1.5 justification enum values", () => {
    expect(VEX_JUSTIFICATIONS).toEqual([
      "code_not_present",
      "code_not_reachable",
      "requires_configuration",
      "requires_dependency",
      "requires_environment",
      "protected_by_compiler",
      "protected_at_runtime",
      "protected_at_perimeter",
      "protected_by_mitigating_control",
    ]);
  });

  it("maps known values to their justif.* label keys, unknown to null", () => {
    expect(justificationKey("code_not_reachable")).toBe("justif.code_not_reachable");
    expect(justificationKey("code_not_present")).toBe("justif.code_not_present");
    // often-quoted VEX vocabulary that is NOT part of CycloneDX (S1/S5 alignment)
    expect(justificationKey("vulnerable_code_not_in_execute_path")).toBeNull();
    expect(justificationKey("component_not_present")).toBeNull();
    expect(justificationKey("")).toBeNull();
  });

  it("label keys resolve to real translations in every language", () => {
    for (const lang of ["en", "de", "ja"] as const) {
      setCurrentLang(lang);
      for (const v of VEX_JUSTIFICATIONS) {
        const key = justificationKey(v)!;
        const out = translate(key);
        expect(out).not.toBe(key); // missing key would fall back to the key itself
      }
    }
    setCurrentLang("en");
  });

  it("normalizeJustification sends only known values — empty/unknown never reach the wire", () => {
    expect(normalizeJustification("code_not_reachable")).toBe("code_not_reachable");
    expect(normalizeJustification("  code_not_present  ")).toBe("code_not_present");
    expect(normalizeJustification("")).toBeNull();
    expect(normalizeJustification("some free text")).toBeNull();
    // non-CycloneDX VEX vocabulary is rejected (S1/S5 alignment)
    expect(normalizeJustification("vulnerable_code_not_in_execute_path")).toBeNull();
  });

  it("toIgnoreBody includes the justification only when it is a known value", () => {
    expect(toIgnoreBody({ reason: "r", review_by: "", expires_at: "", justification: "protected_at_runtime" }))
      .toEqual({ reason: "r", review_by: null, expires_at: null, justification: "protected_at_runtime" });
    expect(toIgnoreBody({ reason: "r", review_by: "", expires_at: "", justification: "" }).justification).toBeNull();
    expect(toIgnoreBody({ reason: "r", review_by: "", expires_at: "", justification: "free text" }).justification).toBeNull();
    expect(toIgnoreBody({ reason: "r", review_by: "", expires_at: "" }).justification).toBeNull(); // absent
  });
});
