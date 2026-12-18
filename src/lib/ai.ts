/**
 * P3.23 (Lena): the AI assistant ships prompts, finding details and the API
 * key to whatever base URL is configured. That is fine for HTTPS (a cloud
 * provider is a conscious choice) and for loopback (nothing leaves the
 * machine), but a plain-HTTP address on the network sends all of it
 * unencrypted across the wire. `aiEndpointNeedsWarning` decides whether
 * enabling the assistant needs an explicit confirmation.
 *
 * Scheme-less input is interpreted like the common local tool servers do
 * (Ollama & co default to http): `localhost:11434` stays loopback, while
 * `192.168.1.10:11434` is a network address. Anything unparseable cannot be
 * verified as safe and warns.
 */
export function aiEndpointNeedsWarning(baseUrl: string | null | undefined): boolean {
  const raw = (baseUrl ?? "").trim();
  if (!raw) return false; // empty = engine's default local address
  const candidate = raw.includes("://") ? raw : `http://${raw}`;
  let u: URL;
  try {
    u = new URL(candidate);
  } catch {
    return true; // cannot verify — warn rather than enable blindly
  }
  if (u.protocol !== "https:" && u.protocol !== "http:") return true;
  if (u.protocol === "https:") return false; // encrypted, user chose the endpoint
  const host = u.hostname.toLowerCase();
  const loopback =
    host === "localhost" ||
    host === "127.0.0.1" ||
    host === "::1" ||
    host === "[::1]" ||
    host === "0.0.0.0" ||
    host.endsWith(".localhost");
  return !loopback; // plain http off this machine = unencrypted prompts + key
}
