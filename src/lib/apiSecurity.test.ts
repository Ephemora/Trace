import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const { invokeMock } = vi.hoisted(() => ({ invokeMock: vi.fn() }));
vi.mock("@tauri-apps/api/core", () => ({ invoke: invokeMock }));

import {
  api,
  apiToken,
  authRequiredHint,
  downloadUrl,
  initShellBridge,
  openApiUrl,
  openExternal,
  requestJson,
  subscribeEvents,
} from "./api";

const API_URL = "http://127.0.0.1:47820/api/report";

function response(bytes: number[], opts: {
  type?: string;
  contentLength?: string;
  body?: unknown;
  ok?: boolean;
  status?: number;
  statusText?: string;
  arrayBuffer?: () => Promise<ArrayBuffer>;
} = {}) {
  const data = Uint8Array.from(bytes);
  const headers: Record<string, string> = {};
  if (opts.type) headers["content-type"] = opts.type;
  if (opts.contentLength) headers["content-length"] = opts.contentLength;
  return {
    ok: opts.ok ?? true,
    status: opts.status ?? 200,
    statusText: opts.statusText ?? "OK",
    headers: { get: (key: string) => headers[key.toLowerCase()] ?? null },
    arrayBuffer: opts.arrayBuffer ?? (async () => data.buffer),
    ...(opts.body ? { body: opts.body } : {}),
  } as unknown as Response;
}

describe("API token and browser isolation", () => {
  beforeEach(async () => {
    invokeMock.mockReset();
    invokeMock.mockResolvedValue({ cancelled: false, path: "/tmp/report.json", bytes: 3 });
    vi.stubGlobal("window", {
      __TAURI_INTERNALS__: {},
      __EPHEMORA_SHELL__: true,
      __EPHEMORA_API_PORT__: 47820,
      __EPHEMORA_API_TOKEN__: "test-token",
      open: vi.fn(),
      dispatchEvent: vi.fn(),
    });
    vi.stubGlobal("fetch", vi.fn(async () => response([0, 1, 255])));
    await initShellBridge();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it.each([
    "https://evil.example/api/report",
    "http://127.0.0.1:47821/api/report",
    "http://127.0.0.1:47820.evil.example/api/report",
    "http://user:pass@127.0.0.1:47820/api/report",
    "http://127.0.0.1:47820/not-api/report",
  ])("rejects an unverified file target before fetching: %s", async (url) => {
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
    await expect(downloadUrl(url)).rejects.toThrow();
    expect(fetchMock).not.toHaveBeenCalled();
    expect(invokeMock).not.toHaveBeenCalled();
  });

  it("uses header auth, removes query tokens, and disables redirects", async () => {
    const fetchMock = vi.fn(async (_input: RequestInfo | URL, _init?: RequestInit) => response([0, 1, 255]));
    vi.stubGlobal("fetch", fetchMock);
    await downloadUrl(`${API_URL}?token=query-secret&format=json`, "report.json");
    const [url, init] = fetchMock.mock.calls[0]!;
    expect(url).toBe("http://127.0.0.1:47820/api/report?format=json");
    expect(init!.headers).toEqual({ "X-Ephemora-Token": "test-token" });
    expect(init!.redirect).toBe("error");
  });

  it("applies the same target and redirect policy to JSON requests", async () => {
    const fetchMock = vi.fn(async (_input: RequestInfo | URL, _init?: RequestInit) => ({
      ok: true,
      text: async () => "{}",
    }));
    vi.stubGlobal("fetch", fetchMock);
    await requestJson("/status?token=query-secret");
    const [url, init] = fetchMock.mock.calls[0]!;
    expect(url).toBe("http://127.0.0.1:47820/api/status");
    expect(init!.redirect).toBe("error");
    expect(init!.headers).toEqual({ "X-Ephemora-Token": "test-token" });
  });

  it("takes the token only from the desktop injection, never from the URL", () => {
    const replaceState = vi.fn();
    Object.defineProperty(window, "location", {
      configurable: true,
      value: { href: "http://127.0.0.1:47820/?token=query-secret&x=1" },
    });
    Object.defineProperty(window, "history", { configurable: true, value: { replaceState } });
    expect(apiToken()).toBe("test-token"); // injected, not the query value
    window.__EPHEMORA_API_TOKEN__ = undefined;
    expect(apiToken()).toBeNull(); // no query / storage fallback
    expect(replaceState).not.toHaveBeenCalled();
    expect(api.reportUrl("full", "html")).toBe("http://127.0.0.1:47820/api/reports/full/html");
    expect(api.sbomUrl("project/id", "raw")).toBe("http://127.0.0.1:47820/api/projects/project%2Fid/sbom?format=raw");
    expect(() => api.reportUrl("..", "html")).toThrow();
  });

  it("streams events with the token header and dispatches data payloads", async () => {
    const read = vi.fn()
      .mockResolvedValueOnce({ done: false, value: new TextEncoder().encode("data: ping\n\ndata: status\n\n") })
      .mockResolvedValueOnce({ done: true, value: undefined });
    const releaseLock = vi.fn();
    const fetchMock = vi.fn(async (_input: RequestInfo | URL, _init?: RequestInit) => ({
      ok: true,
      status: 200,
      statusText: "OK",
      body: { getReader: () => ({ read, releaseLock }) },
    }));
    vi.stubGlobal("fetch", fetchMock);
    const seen: string[] = [];
    await subscribeEvents(new AbortController().signal, (d) => seen.push(d));
    expect(seen).toEqual(["ping", "status"]);
    const [url, init] = fetchMock.mock.calls[0]!;
    expect(url).toBe("http://127.0.0.1:47820/api/events");
    expect(init!.headers).toEqual({ "X-Ephemora-Token": "test-token", Accept: "text/event-stream" });
    expect(init!.redirect).toBe("error");
  });

  it("latches auth-required on a 401 event stream", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => ({ ok: false, status: 401, statusText: "Unauthorized" })));
    await expect(subscribeEvents(new AbortController().signal, () => {})).rejects.toMatchObject({ status: 401 });
    expect(authRequiredHint()).toBe(true);
  });

  it("rejects a declared oversized response before buffering it", async () => {
    const arrayBuffer = vi.fn(async () => new ArrayBuffer(4));
    vi.stubGlobal("fetch", vi.fn(async () => response([1, 2, 3, 4], {
      contentLength: "4",
      arrayBuffer,
    })));
    await expect(downloadUrl(API_URL, "report.json", { maxBytes: 3 })).rejects.toThrow("byte limit");
    expect(arrayBuffer).not.toHaveBeenCalled();
    expect(invokeMock).not.toHaveBeenCalled();
  });

  it("caps streamed responses and cancels the reader", async () => {
    const cancel = vi.fn(async () => undefined);
    const read = vi.fn()
      .mockResolvedValueOnce({ done: false, value: Uint8Array.from([1, 2]) })
      .mockResolvedValueOnce({ done: false, value: Uint8Array.from([3, 4]) });
    const releaseLock = vi.fn();
    const body = { getReader: () => ({ read, cancel, releaseLock }) };
    vi.stubGlobal("fetch", vi.fn(async () => response([1, 2, 3, 4], { body })));
    await expect(downloadUrl(API_URL, "report.json", { maxBytes: 3 })).rejects.toThrow("byte limit");
    expect(cancel).toHaveBeenCalled();
    expect(releaseLock).toHaveBeenCalled();
    expect(invokeMock).not.toHaveBeenCalled();
  });

  it("passes abort signals through and refuses an already aborted request", async () => {
    const controller = new AbortController();
    invokeMock.mockResolvedValue({ cancelled: false, path: "/tmp/report.json", bytes: 1 });
    const fetchMock = vi.fn(async (_input: RequestInfo | URL, _init?: RequestInit) => response([1]));
    vi.stubGlobal("fetch", fetchMock);
    await downloadUrl(API_URL, "report.json", controller.signal);
    expect(fetchMock.mock.calls[0]![1]?.signal).toBe(controller.signal);

    controller.abort();
    fetchMock.mockClear();
    await expect(downloadUrl(API_URL, "report.json", { signal: controller.signal })).rejects.toMatchObject({ name: "AbortError" });
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("opens external links with noopener and noreferrer", async () => {
    window.__TAURI_INTERNALS__ = undefined;
    const opened = { opener: {} as unknown };
    const open = vi.fn(() => opened);
    window.open = open as unknown as typeof window.open;
    await expect(openExternal("https://example.com/advisory")).resolves.toBe(true);
    expect(open).toHaveBeenCalledWith("https://example.com/advisory", "_blank", "noopener,noreferrer");
    expect(opened.opener).toBeNull();
  });

  it("previews HTML in a sandboxed document instead of an active blob", async () => {
    window.__TAURI_INTERNALS__ = undefined;
    const frame = { setAttribute: vi.fn(), title: "", srcdoc: "" };
    const doc = {
      open: vi.fn(),
      write: vi.fn(),
      close: vi.fn(),
      querySelector: vi.fn(() => frame),
    };
    const opened = { opener: {} as unknown, document: doc, close: vi.fn() };
    window.open = vi.fn(() => opened) as unknown as typeof window.open;
    const createObjectURL = vi.spyOn(URL, "createObjectURL");
    const htmlBytes = Array.from(new TextEncoder().encode("<script>globalThis.pwned=true</script>"));
    vi.stubGlobal("fetch", vi.fn(async () => response(htmlBytes, { type: "text/html; charset=utf-8" })));

    await expect(openApiUrl("http://127.0.0.1:47820/api/reports/full/html", "report.html")).resolves.toEqual({
      status: "browser", bytes: htmlBytes.length,
    });
    expect(window.open).toHaveBeenCalledWith("about:blank", "_blank");
    expect(frame.setAttribute).toHaveBeenCalledWith("sandbox", "");
    expect(frame.srcdoc).toContain("Content-Security-Policy");
    expect(frame.srcdoc).toContain("<script>");
    expect(doc.write.mock.calls[0][0]).not.toContain("<script>");
    expect(createObjectURL).not.toHaveBeenCalled();
    expect(opened.opener).toBeNull();
  });
});
