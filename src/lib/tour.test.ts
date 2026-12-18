import { describe, expect, it } from "vitest";
import { isDeepLink, pickTourLang, shouldAutoOpenTour } from "./tour";

describe("pickTourLang (tour initial language follows the stored app language)", () => {
  it("prefers the stored app language ephemora.lang", () => {
    expect(pickTourLang("de", "en-US")).toBe("de");
    expect(pickTourLang("ja", "en-US")).toBe("ja");
    expect(pickTourLang("en", "de-DE")).toBe("en");
  });

  it("falls back to the browser language when nothing valid is stored", () => {
    expect(pickTourLang(null, "de-DE")).toBe("de");
    expect(pickTourLang(null, "ja-JP")).toBe("ja");
    expect(pickTourLang(null, "en-US")).toBe("en");
    expect(pickTourLang("bogus", "fr-FR")).toBe("en");
    expect(pickTourLang(null, undefined)).toBe("en");
  });
});

describe("isDeepLink", () => {
  it("treats only the root route as non-deep-link", () => {
    expect(isDeepLink("/")).toBe(false);
    expect(isDeepLink("///")).toBe(false);
    expect(isDeepLink("")).toBe(false);
  });

  it("flags project, finding and CVE deep links", () => {
    expect(isDeepLink("/assets/123")).toBe(true);
    expect(isDeepLink("/assets/123/components/456")).toBe(true);
    expect(isDeepLink("/findings/f1")).toBe(true);
    expect(isDeepLink("/cves/CVE-2024-0001")).toBe(true);
    expect(isDeepLink("/assets/123/")).toBe(true);
  });
});

describe("shouldAutoOpenTour (Lena#7/8: never over a deep link)", () => {
  it("opens on the root route when the tour has not been seen", () => {
    expect(shouldAutoOpenTour(false, "/")).toBe(true);
  });

  it("never opens on a deep link, seen or not", () => {
    expect(shouldAutoOpenTour(false, "/assets/123")).toBe(false);
    expect(shouldAutoOpenTour(false, "/findings/f1")).toBe(false);
    expect(shouldAutoOpenTour(true, "/assets/123")).toBe(false);
  });

  it("stays closed once the tour was seen", () => {
    expect(shouldAutoOpenTour(true, "/")).toBe(false);
  });
});
