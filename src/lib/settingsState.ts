/** Match the backend's tolerant boolean settings without enabling unknown values. */
export function settingBoolOr(value: unknown, fallback: boolean): boolean {
  if (typeof value === "boolean") return value;
  if (typeof value === "number") return Number.isInteger(value) ? value !== 0 : fallback;
  if (typeof value !== "string") return fallback;
  switch (value.trim().toLowerCase()) {
    case "true":
    case "1":
    case "yes":
    case "on":
      return true;
    case "false":
    case "0":
    case "no":
    case "off":
    case "":
      return false;
    default:
      return fallback;
  }
}

/** The core outdated gate is strict: only a real JSON boolean true enables it. */
export function outdatedCheckEnabled(value: unknown): boolean {
  return value === true;
}

/** Prefer the centrally derived bootstrap data_dir over legacy DB/native values. */
export function dataDirDisplay(bootstrapValue: unknown, ...fallbacks: unknown[]): string {
  for (const value of [bootstrapValue, ...fallbacks]) {
    if (typeof value === "string" && value.trim()) return value;
  }
  return "";
}
