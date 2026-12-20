import { describe, expect, it } from "vitest";
import { dataDirDisplay, outdatedCheckEnabled, settingBoolOr } from "./settingsState";

describe("settings boolean contract", () => {
  it("uses the core's strict JSON boolean for outdated_check_enabled", () => {
    expect(outdatedCheckEnabled(true)).toBe(true);
    expect(outdatedCheckEnabled(false)).toBe(false);
    for (const value of [undefined, null, "true", "1", 1, 0, " YES ", "off", {}, "not-a-boolean"]) {
      expect(outdatedCheckEnabled(value)).toBe(false);
    }
  });

  it("retains tolerant parsing for other setting_bool consumers", () => {
    expect(settingBoolOr("true", false)).toBe(true);
    expect(settingBoolOr(1, false)).toBe(true);
    expect(settingBoolOr(" YES ", false)).toBe(true);
    expect(settingBoolOr("off", true)).toBe(false);
    expect(settingBoolOr("unknown", true)).toBe(true);
  });
});

describe("data dir display", () => {
  it("prefers the centrally derived bootstrap value over legacy DB/native values", () => {
    expect(dataDirDisplay("/central", "/db-parent", "/native")).toBe("/central");
    expect(dataDirDisplay("", "/db-parent", "/native")).toBe("/db-parent");
    expect(dataDirDisplay(null, 42, " ")).toBe("");
  });
});
