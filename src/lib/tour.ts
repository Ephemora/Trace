/**
 * Tour (onboarding) pure decisions — Lena#7/8 follow-up (S5).
 *
 * The tour's "seen" flag lives in localStorage ("ephemora.onboarding", once per
 * installation — same pattern as "ephemora.lang" / "ephemora.theme"), and the
 * tour's initial language follows the stored app language ("ephemora.lang").
 * What was still missing: the tour auto-opened on top of deep links (project /
 * finding / CVE links opened in a fresh tab) and blocked them. These pure
 * helpers make that decision testable; Onboarding.tsx wires them in.
 */
import type { Lang } from "./i18n";

/**
 * The tour's initial language: the stored app language ("ephemora.lang") wins,
 * then the browser language, else English. A missing/invalid stored value is
 * NOT an error — it just falls through to the browser language, exactly like
 * the previous detectLang() in Onboarding.tsx.
 */
export function pickTourLang(stored: string | null, navLanguage: string | undefined): Lang {
  if (stored === "en" || stored === "de" || stored === "ja") return stored;
  const nav = (navLanguage ?? "").toLowerCase();
  if (nav.startsWith("de")) return "de";
  if (nav.startsWith("ja")) return "ja";
  return "en";
}

/** A deep link is any route beyond the root "/" (trailing slashes ignored). */
export function isDeepLink(path: string): boolean {
  const p = path.replace(/\/+$/, "") || "/";
  return p !== "/";
}

/**
 * Lena#7/8: never auto-open the tour over a deep link. The tour auto-opens
 * only on the root route and only when it has not been seen yet (the
 * localStorage flag). Replaying from Settings → General is unaffected — that
 * path dispatches the replay event explicitly and is not gated here.
 */
export function shouldAutoOpenTour(seen: boolean, path: string): boolean {
  return !seen && !isDeepLink(path);
}
