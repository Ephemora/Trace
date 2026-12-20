import { beforeEach, afterEach, describe, expect, it, vi } from "vitest";

const { invokeMock } = vi.hoisted(() => ({ invokeMock: vi.fn() }));
vi.mock("@tauri-apps/api/core", () => ({ invoke: invokeMock }));

import { downloadUrl, EXTERNAL_URL_ERROR_EVENT, initShellBridge, openApiUrl, openExternal } from "./api";

function response(bytes: number[]) {
  const data = Uint8Array.from(bytes);
  return {
    ok: true,
    statusText: "OK",
    headers: { get: () => "application/octet-stream" },
    arrayBuffer: async () => data.buffer,
  } as unknown as Response;
}

describe("desktop file integration", () => {
  beforeEach(async () => {
    invokeMock.mockReset();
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

  afterEach(() => vi.unstubAllGlobals());

  it("passes exact bytes to shell_save_file and returns its confirmation", async () => {
    invokeMock.mockResolvedValue({ cancelled: false, path: "/tmp/report.json", bytes: 3 });
    await expect(downloadUrl("http://127.0.0.1:47820/api/report", "report.json")).resolves.toEqual({
      status: "saved", path: "/tmp/report.json", bytes: 3,
    });
    expect(invokeMock).toHaveBeenCalledWith("shell_save_file", {
      filename: "report.json", data: [0, 1, 255],
    });
    expect(window.open).not.toHaveBeenCalled();
  });

  it("treats a cancelled save dialog as cancellation, not success", async () => {
    invokeMock.mockResolvedValue({ cancelled: true });
    await expect(downloadUrl("http://127.0.0.1:47820/api/report", "report.json")).resolves.toEqual({ status: "cancelled" });
    expect(window.open).not.toHaveBeenCalled();
  });

  it("uses shell_preview_file for authenticated HTML/PDF bytes", async () => {
    invokeMock.mockResolvedValue({ opened: true, path: "/tmp/preview/report.html", bytes: 3 });
    await expect(openApiUrl("http://127.0.0.1:47820/api/reports/full/html", "report.html")).resolves.toEqual({
      status: "opened", path: "/tmp/preview/report.html", bytes: 3,
    });
    expect(invokeMock).toHaveBeenCalledWith("shell_preview_file", {
      filename: "report.html", data: [0, 1, 255],
    });
    expect(window.open).not.toHaveBeenCalled();
  });

  it("rejects an unconfirmed native result instead of reporting success", async () => {
    invokeMock.mockResolvedValue({ cancelled: false, path: "/tmp/report.json", bytes: 99 });
    await expect(downloadUrl("http://127.0.0.1:47820/api/report", "report.json")).rejects.toThrow("byte count");
  });

  it("emits a visible error event for unsupported external schemes", async () => {
    await expect(openExternal("blob:internal-preview")).resolves.toBe(false);
    expect(window.dispatchEvent).toHaveBeenCalledTimes(1);
    const event = vi.mocked(window.dispatchEvent).mock.calls[0][0] as CustomEvent<string>;
    expect(event.type).toBe(EXTERNAL_URL_ERROR_EVENT);
    expect(event.detail).toBe("blob:internal-preview");
  });

  it("uses the validated shell command for external links in Tauri", async () => {
    invokeMock.mockResolvedValue(undefined);
    await expect(openExternal("https://example.com/advisory")).resolves.toBe(true);
    expect(invokeMock).toHaveBeenCalledWith("shell_open_external", {
      url: "https://example.com/advisory",
    });
    expect(window.open).not.toHaveBeenCalled();
  });

  it("falls back to a noopener browser window when the shell opener fails", async () => {
    invokeMock.mockRejectedValue(new Error("opener unavailable"));
    const opened = { opener: {} as unknown };
    const open = vi.fn(() => opened);
    window.open = open as unknown as typeof window.open;
    await expect(openExternal("https://example.com/advisory")).resolves.toBe(true);
    expect(open).toHaveBeenCalledWith("https://example.com/advisory", "_blank", "noopener,noreferrer");
    expect(opened.opener).toBeNull();
  });
});
