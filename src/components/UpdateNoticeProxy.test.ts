import { afterEach, describe, expect, it, vi } from "vitest";

function jsonResponse(payload: unknown): Response {
  return {
    ok: true,
    statusText: "OK",
    text: async () => JSON.stringify(payload),
  } as unknown as Response;
}

async function setup(settings: Record<string, unknown>, manifest: unknown) {
  vi.resetModules();
  const windowMock = {
    __EPHEMORA_API_PORT__: 47820,
    __EPHEMORA_API_TOKEN__: "test-token",
    setTimeout: globalThis.setTimeout,
    clearTimeout: globalThis.clearTimeout,
  };
  vi.stubGlobal("window", windowMock);
  vi.stubGlobal("localStorage", {
    getItem: (key: string) => key === "ephemora_update_url" ? "https://evil.example/legacy.json" : null,
    setItem: vi.fn(), removeItem: vi.fn(),
  });
  const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
    const url = String(input);
    if (url.endsWith("/api/settings")) return jsonResponse(settings);
    if (url.endsWith("/api/update-check")) return jsonResponse(manifest);
    throw new Error(`unexpected direct request: ${url}`);
  });
  vi.stubGlobal("fetch", fetchMock);
  const { checkForUpdates } = await import("./UpdateNotice");
  return { checkForUpdates, fetchMock };
}

afterEach(() => vi.unstubAllGlobals());

describe("authenticated update proxy", () => {
  it("uses DB settings and the backend proxy, ignoring a legacy localStorage URL", async () => {
    const { checkForUpdates, fetchMock } = await setup(
      { update_manifest_url: "https://updates.example.com/manifest.json" },
      { version: "0.2.0", url: "https://updates.example.com/download" },
    );
    await expect(checkForUpdates("0.1.0")).resolves.toMatchObject({ state: "update" });
    const urls = fetchMock.mock.calls.map(([input]) => String(input));
    expect(urls).toEqual([
      "http://127.0.0.1:47820/api/settings",
      "http://127.0.0.1:47820/api/update-check",
    ]);
    expect(urls.some((url) => url.includes("evil.example"))).toBe(false);
  });

  it("rejects a download on a different host instead of opening it", async () => {
    const { checkForUpdates } = await setup(
      { update_manifest_url: "https://updates.example.com/manifest.json" },
      { version: "0.2.0", url: "https://evil.example/download" },
    );
    await expect(checkForUpdates("0.1.0")).resolves.toEqual({ state: "unavailable" });
  });

  it("does not fetch an invalid plain-HTTP DB source", async () => {
    const { checkForUpdates, fetchMock } = await setup(
      { update_manifest_url: "http://updates.example.com/manifest.json" },
      { version: "0.2.0" },
    );
    await expect(checkForUpdates("0.1.0")).resolves.toEqual({ state: "unavailable" });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(String(fetchMock.mock.calls[0][0]).endsWith("/api/settings")).toBe(true);
  });
});
