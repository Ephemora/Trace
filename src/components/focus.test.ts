import { afterEach, describe, expect, it, vi } from "vitest";

const reactMocks = vi.hoisted(() => ({
  useState: vi.fn(),
  useEffect: vi.fn(),
  useRef: vi.fn(),
  useId: vi.fn(),
  useMemo: vi.fn(),
}));
const shellMocks = vi.hoisted(() => ({
  useStore: vi.fn(),
  useAsync: vi.fn(),
  useRoute: vi.fn(),
}));

vi.mock("react", async () => {
  const actual = await vi.importActual<typeof import("react")>("react");
  return { ...actual, ...reactMocks };
});

vi.mock("../lib/i18n", async () => {
  const actual = await vi.importActual<typeof import("../lib/i18n")>("../lib/i18n");
  return {
    ...actual,
    useI18n: () => ({ t: (key: string) => key }),
  };
});

vi.mock("../lib/store", async () => {
  const actual = await vi.importActual<typeof import("../lib/store")>("../lib/store");
  return { ...actual, useStore: shellMocks.useStore, useAsync: shellMocks.useAsync };
});

vi.mock("../lib/router", async () => {
  const actual = await vi.importActual<typeof import("../lib/router")>("../lib/router");
  return { ...actual, useRoute: shellMocks.useRoute };
});

vi.mock("./UpdateNotice", () => ({ getAppVersion: vi.fn() }));

afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

function stubWindow() {
  const listeners = new Map<string, (event: any) => void>();
  const windowMock = {
    addEventListener: vi.fn((type: string, listener: (event: any) => void) => listeners.set(type, listener)),
    removeEventListener: vi.fn((type: string) => listeners.delete(type)),
    setTimeout: vi.fn(),
  };
  vi.stubGlobal("window", windowMock);
  return { listeners, windowMock };
}

describe("CopyButton clipboard fallback focus", () => {
  async function runFallback(execCommand: () => boolean, onError?: (message: string) => void) {
    const { windowMock } = stubWindow();
    const events: string[] = [];
    const documentMock: any = {
      activeElement: null,
      body: { appendChild: vi.fn() },
      createElement: vi.fn(),
      execCommand: vi.fn(execCommand),
    };
    const previousFocus: any = {
      focus: vi.fn(() => {
        events.push("focus");
        documentMock.activeElement = previousFocus;
      }),
    };
    const textarea: any = {
      style: {},
      setAttribute: vi.fn(),
      select: vi.fn(() => {
        events.push("select");
        documentMock.activeElement = textarea;
      }),
      remove: vi.fn(() => {
        events.push("remove");
        documentMock.activeElement = null;
      }),
    };
    documentMock.activeElement = previousFocus;
    documentMock.createElement.mockReturnValue(textarea);
    vi.stubGlobal("document", documentMock);
    vi.stubGlobal("navigator", {
      clipboard: { writeText: vi.fn(() => Promise.reject(new Error("Clipboard API unavailable"))) },
    });
    reactMocks.useState.mockReturnValue(["idle", vi.fn()]);
    const { CopyButton } = await import("./ui");
    const button = CopyButton({ text: "copy me", onError }) as any;
    await button.props.onClick();
    return { documentMock, events, previousFocus, textarea, windowMock };
  }

  it("restores the previous focus after removing the fallback textarea", async () => {
    const result = await runFallback(() => true);
    expect(result.textarea.remove).toHaveBeenCalledTimes(1);
    expect(result.previousFocus.focus).toHaveBeenCalledTimes(1);
    expect(result.events).toEqual(["select", "remove", "focus"]);
    expect(result.documentMock.activeElement).toBe(result.previousFocus);
  });

  it("restores focus and reports an error when execCommand throws", async () => {
    const onError = vi.fn();
    const result = await runFallback(() => { throw new Error("copy failed"); }, onError);
    expect(result.textarea.remove).toHaveBeenCalledTimes(1);
    expect(result.previousFocus.focus).toHaveBeenCalledTimes(1);
    expect(onError).toHaveBeenCalledTimes(1);
    expect(result.windowMock.setTimeout).toHaveBeenCalledTimes(1);
  });
});

describe("NotificationsTray outside mousedown focus", () => {
  async function renderTray(open: boolean) {
    const { listeners } = stubWindow();
    const setOpen = vi.fn();
    const containerRef = { current: { contains: vi.fn(() => false) } };
    const bellRef = { current: { focus: vi.fn() } };
    const panelRef = { current: { focus: vi.fn() } };
    const effects: { callback: () => void; deps?: unknown[] }[] = [];
    reactMocks.useState.mockReturnValue([open, setOpen]);
    reactMocks.useRef
      .mockReturnValueOnce(containerRef)
      .mockReturnValueOnce(bellRef)
      .mockReturnValueOnce(panelRef);
    reactMocks.useEffect.mockImplementation((callback: () => void, deps?: unknown[]) => {
      effects.push({ callback, deps });
    });
    shellMocks.useStore.mockReturnValue({ status: null, refreshStatus: vi.fn(), toast: vi.fn() });
    shellMocks.useAsync.mockReturnValue({ data: [], reload: vi.fn(), error: null });
    shellMocks.useRoute.mockReturnValue({ path: "/" });
    const { Topbar } = await import("./Shell");
    const topbar = Topbar() as any;
    const trayElement = (topbar.props.children as any[]).find(
      (child) => child?.type?.name === "NotificationsTray",
    );
    expect(trayElement).toBeDefined();
    trayElement.type();
    effects[0].callback();
    return { bellRef, effects, listeners, setOpen };
  }

  it("does not move focus to the bell when the tray is already closed", async () => {
    const { bellRef, effects, listeners, setOpen } = await renderTray(false);
    expect(effects[0].deps).toEqual([false]);
    listeners.get("mousedown")?.({ target: {} });
    expect(setOpen).not.toHaveBeenCalled();
    expect(bellRef.current.focus).not.toHaveBeenCalled();
  });

  it("closes an open tray and returns focus to the bell", async () => {
    const { bellRef, effects, listeners, setOpen } = await renderTray(true);
    expect(effects[0].deps).toEqual([true]);
    listeners.get("mousedown")?.({ target: {} });
    expect(setOpen).toHaveBeenCalledWith(false);
    expect(bellRef.current.focus).toHaveBeenCalledTimes(1);
  });
});
