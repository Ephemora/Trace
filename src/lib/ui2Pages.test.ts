/**
 * Pure-logic tests for the Welle-6 UI-2 helpers that live in page components
 * (Assets.tsx / Finding.tsx). Assets.tsx cannot be imported in vitest's node
 * environment because GraphView pulls in sigma/WebGL — the mock below removes
 * exactly that import; everything else loads for real.
 */
import { describe, expect, it, vi } from "vitest";
import { translate, type MessageKey } from "./i18n";
import type { FixResult } from "./types";

vi.mock("../pages/GraphView", () => ({ GraphView: () => null }));

import { pathSubmitError } from "../pages/Assets";
import { uneditedManifest } from "../pages/Finding";

// Live translator (en is the default language in the test env). A missing key
// would come back as the key string itself, so these assertions also prove the
// new ui2.* keys exist in the English dictionary.
const t = (k: MessageKey, vars?: Record<string, string | number>) => translate(k, vars);

describe("pathSubmitError (Lena#1)", () => {
  it("maps the backend \"Path does not exist\" error to the clear localized message", () => {
    const err = new Error("Path does not exist: /Users/mimiai/.vibe/worktrees/");
    expect(pathSubmitError(t, err)).toBe(translate("ui2.pathNotExists", { p: "/Users/mimiai/.vibe/worktrees/" }));
    expect(pathSubmitError(t, err)).toContain("Folder does not exist");
  });

  it("matches case-insensitively and trims the captured path", () => {
    expect(pathSubmitError(t, new Error("PATH DOES NOT EXIST:  /tmp/nope  "))).toBe(translate("ui2.pathNotExists", { p: "/tmp/nope" }));
  });

  it("passes every other error through unchanged (never reword a different failure)", () => {
    expect(pathSubmitError(t, new Error("git clone failed: auth"))).toBe("git clone failed: auth");
    expect(pathSubmitError(t, "plain string failure")).toBe("plain string failure");
    expect(pathSubmitError(t, null)).toBe("");
    expect(pathSubmitError(t, undefined)).toBe("");
  });
});

describe("uneditedManifest (Tom#5)", () => {
  const fix = (updated_files: string[], skipped: string[]): Pick<FixResult, "updated_files" | "skipped"> => ({ updated_files, skipped });

  it("warns when lockfiles change but package.json is reported as a manual manifest", () => {
    // Tom's case: only package-lock.json would be edited, package.json pins the old version.
    expect(uneditedManifest(fix(["/proj/package-lock.json"], ["package.json: range-based manifest — run your package manager after editing"]))).toBe("package.json");
  });

  it("names any manual manifest of the skip list (cargo.toml, pyproject.toml, …)", () => {
    expect(uneditedManifest(fix(["/proj/Cargo.lock"], ["Cargo.toml: range-based manifest — run your package manager after editing"]))).toBe("Cargo.toml");
    expect(uneditedManifest(fix(["/proj/requirements.txt"], ["pyproject.toml: range-based manifest — run your package manager after editing"]))).toBe("pyproject.toml");
    expect(uneditedManifest(fix(["/proj/app.csproj"], ["app.csproj: edit the dependency version manually"]))).toBe("app.csproj");
  });

  it("stays silent when no lockfile change is in play (manual-only fix)", () => {
    expect(uneditedManifest(fix([], ["package.json: range-based manifest — run your package manager after editing"]))).toBeNull();
  });

  it("stays silent when every relevant manifest was edited (no skipped manifest)", () => {
    expect(uneditedManifest(fix(["/proj/package-lock.json"], []))).toBeNull();
    expect(uneditedManifest(fix(["/proj/package-lock.json"], ["/proj/other.txt: symbolic link — skipped (lockfile edits never follow links out of the project folder)"]))).toBeNull();
  });

  it("never mistakes a containment skip (full path) for a bare manifest name", () => {
    expect(uneditedManifest(fix(["/proj/package-lock.json"], ["/proj/package.json: outside the project folder — skipped"]))).toBeNull();
  });
});
