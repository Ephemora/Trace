import { beforeEach, describe, expect, it, vi } from "vitest";

const { downloadMock, previewMock, reportUrlMock } = vi.hoisted(() => ({
  downloadMock: vi.fn(),
  previewMock: vi.fn(),
  reportUrlMock: vi.fn(),
}));

vi.mock("../lib/api", () => ({
  api: { reportUrl: reportUrlMock, projects: vi.fn(), scans: vi.fn() },
  downloadUrl: downloadMock,
  openApiUrl: previewMock,
}));
vi.mock("../lib/store", () => ({ useAsync: vi.fn(), useStore: vi.fn() }));
vi.mock("../lib/i18n", () => ({ useI18n: vi.fn() }));
vi.mock("../components/ui", () => ({
  Button: () => null,
  Chip: () => null,
  PageHead: () => null,
  SectionHead: () => null,
}));

import { runReport } from "./Reports";

describe("report download action", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    reportUrlMock.mockReturnValue("http://127.0.0.1:47820/api/reports/full/html");
  });

  it.each(["html", "pdf"])("uses one download and no second preview for %s", async (format) => {
    downloadMock.mockResolvedValue({ status: "saved", path: "/tmp/report", bytes: 3 });
    await expect(runReport("full", format)).resolves.toBe("native");
    expect(reportUrlMock).toHaveBeenCalledWith("full", format, undefined);
    expect(downloadMock).toHaveBeenCalledTimes(1);
    expect(downloadMock).toHaveBeenCalledWith(
      "http://127.0.0.1:47820/api/reports/full/html",
      `ephemora-trace-full.${format}`,
    );
    expect(previewMock).not.toHaveBeenCalled();
  });

  it("preserves browser and cancelled results and the CSV filename contract", async () => {
    downloadMock
      .mockResolvedValueOnce({ status: "browser", bytes: 3 })
      .mockResolvedValueOnce({ status: "cancelled" });
    await expect(runReport("full", "json")).resolves.toBe("browser");
    await expect(runReport("full", "feed_csv")).resolves.toBe("cancelled");
    expect(downloadMock).toHaveBeenNthCalledWith(1, expect.any(String), "ephemora-trace-full.json");
    expect(downloadMock).toHaveBeenNthCalledWith(2, expect.any(String), "ephemora-trace-full.csv");
    expect(previewMock).not.toHaveBeenCalled();
  });
});
