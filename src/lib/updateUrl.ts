const CREDENTIAL_PARAM_KEYS = new Set([
  "token", "apikey", "accesstoken", "authorization", "auth", "authtoken",
  "refreshtoken", "idtoken", "password", "passwd", "pwd", "secret",
  "clientsecret", "credential", "credentials", "key", "session",
  "sessionid", "jwt", "signature", "sig", "accesskey", "secretkey",
  "privatekey",
]);

function decodeParam(value: string): string {
  let decoded = value;
  for (let i = 0; i < 5; i += 1) {
    try {
      const next = decodeURIComponent(decoded);
      if (next === decoded) break;
      decoded = next;
    } catch {
      break;
    }
  }
  return decoded;
}

function isCredentialParamKey(key: string, pathLike = false): boolean {
  const normalized = decodeParam(key)
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .toLowerCase();
  if (CREDENTIAL_PARAM_KEYS.has(normalized.replace(/[^a-z0-9]/g, ""))) return true;
  const parts = normalized.split(pathLike && key.startsWith("/") ? /[-_.\s:]+/ : /[^a-z0-9]+/);
  return parts.some((part) => CREDENTIAL_PARAM_KEYS.has(part));
}

function hasCredentialParams(raw: string, pathLike = false): boolean {
  if (/%(?![0-9a-f]{2})/i.test(raw)) return true;
  const decoded = decodeParam(raw);
  const params = new URLSearchParams(decoded.replace(/[#?;]/g, "&"));
  // A fragment without assignments may be an opaque route such as #/docs/token.
  const opaque = pathLike && !/[=?#;]/.test(raw);
  for (const [key, value] of params) {
    if (isCredentialParamKey(key, opaque)) return true;
    if (value.includes("=") && isCredentialParamKey(value)) return true;
    if (!value.includes("=") && value.includes(":") && isCredentialParamKey(value, true)) return true;
  }
  return false;
}

function hasUserinfo(raw: string, url: URL): boolean {
  if (url.username || url.password) return true;
  // The URL parser drops empty userinfo, so also inspect the raw authority.
  const authority = /^[a-z][a-z0-9+.-]*:[\\/]+([^\\/?#]*)/i.exec(raw.trim())?.[1];
  return authority?.includes("@") ?? false;
}

/** Parse an HTTPS update URL without userinfo or credential-bearing parameters. */
export function parseUpdateHttpsUrl(raw: string): URL | null {
  if (!raw.trim()) return null;
  try {
    const url = new URL(raw.trim());
    if (
      url.protocol !== "https:" ||
      !url.hostname ||
      hasUserinfo(raw, url) ||
      hasCredentialParams(url.search.slice(1)) ||
      hasCredentialParams(url.hash.slice(1), true)
    ) return null;
    return url;
  } catch {
    return null;
  }
}

export function isValidUpdateManifestUrl(raw: string): boolean {
  return parseUpdateHttpsUrl(raw) !== null;
}

function effectivePort(url: URL): string {
  return url.port || (url.protocol === "https:" ? "443" : "");
}

/** The manifest download must stay on the manifest's host and effective port. */
export function isSameUpdateHost(candidate: string, manifest: string): boolean {
  const a = parseUpdateHttpsUrl(candidate);
  const b = parseUpdateHttpsUrl(manifest);
  return !!a && !!b && a.hostname === b.hostname && effectivePort(a) === effectivePort(b);
}
