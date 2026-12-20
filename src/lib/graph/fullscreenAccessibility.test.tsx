import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it, vi } from "vitest";
import { GraphView } from "../../pages/GraphView";
import { I18nProvider } from "../i18n";
import { registerDialog } from "../dialogStack";
import type { Graph as ApiGraph } from "../types";

const mocks = vi.hoisted(() => ({
  setFullscreenMode: vi.fn(),
  useDialogFocus: vi.fn(),
}));

vi.mock("react", async () => {
  const actual = await vi.importActual<typeof import("react")>("react");
  return {
    ...actual,
    useState: (initial: unknown) => {
      const state = actual.useState(initial);
      return initial === "off" ? (["fallback", mocks.setFullscreenMode] as const) : state;
    },
  };
});

vi.mock("../dialogStack", async () => {
  const actual = await vi.importActual<typeof import("../dialogStack")>("../dialogStack");
  return { ...actual, useDialogFocus: mocks.useDialogFocus };
});

const edgelessGraph: ApiGraph = {
  project_id: "project:root",
  nodes: [
    { id: "project:root", type: "project", data: { label: "Root", kind: "project" } },
    {
      id: "comp:only",
      type: "component",
      data: { name: "Only", version: "1.0.0", ecosystem: "npm", direct: true },
    },
  ],
  edges: [],
  note: "",
};

let cleanupDialog: (() => void) | undefined;

afterEach(() => {
  cleanupDialog?.();
  cleanupDialog = undefined;
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

class FakeElement {
  children: FakeElement[] = [];
  parentElement: FakeElement | null = null;
  focusables: FakeElement[] = [];
  isConnected = true;
  classList = { contains: (_name: string) => false };
  private attributes = new Map<string, string>();

  append(...children: FakeElement[]) {
    for (const child of children) {
      child.parentElement = this;
      this.children.push(child);
    }
  }
  contains(other: FakeElement | null): boolean {
    return other === this || this.children.some((child) => child.contains(other));
  }
  querySelectorAll() { return this.focusables; }
  focus() { (globalThis as any).document.activeElement = this; }
  getAttribute(name: string) { return this.attributes.get(name) ?? null; }
  hasAttribute(name: string) { return this.attributes.has(name); }
  setAttribute(name: string, value: string) { this.attributes.set(name, value); }
  removeAttribute(name: string) { this.attributes.delete(name); }
}

function keyEvent(key: string, shiftKey = false) {
  return {
    key,
    shiftKey,
    preventDefault: vi.fn(),
    stopPropagation: vi.fn(),
    stopImmediatePropagation: vi.fn(),
  } as unknown as KeyboardEvent;
}

describe("GraphView fullscreen fallback dialog integration", () => {
  it("renders modal dialog semantics and activates the shared focus manager", () => {
    const html = renderToStaticMarkup(
      createElement(I18nProvider, null, createElement(GraphView, { graph: edgelessGraph, projectId: "project:root" })),
    );
    expect(html).toContain('role="dialog"');
    expect(html).toContain('aria-modal="true"');
    expect(html).toContain('tabindex="-1"');
    expect(html).toContain('aria-pressed="true"');
    expect(mocks.useDialogFocus).toHaveBeenCalled();
    const calls = mocks.useDialogFocus.mock.calls;
    expect(calls[calls.length - 1]?.[2]).toBe(true);
  });

  it("keeps zoom controls inside the fullscreen graph dialog", () => {
    const html = renderToStaticMarkup(
      createElement(I18nProvider, null, createElement(GraphView, { graph: edgelessGraph, projectId: "project:root" })),
    );
    const wrapStart = html.indexOf('class="graph-wrap is-fullscreen"');
    const zoomStart = html.indexOf("graph-fullscreen-zoom");
    expect(wrapStart).toBeGreaterThanOrEqual(0);
    expect(zoomStart).toBeGreaterThan(wrapStart);
  });

  it("routes the dialog close callback back to the fullscreen state", () => {
    renderToStaticMarkup(
      createElement(I18nProvider, null, createElement(GraphView, { graph: edgelessGraph, projectId: "project:root" })),
    );
    const calls = mocks.useDialogFocus.mock.calls;
    const close = calls[calls.length - 1]?.[1] as () => void;
    close();
    expect(mocks.setFullscreenMode).toHaveBeenCalledWith("off");
  });
});

describe("GraphView fullscreen fallback dialog behavior", () => {
  it("traps focus, isolates the background, handles Escape and restores the fullscreen trigger", () => {
    const body = new FakeElement();
    const background = new FakeElement();
    const dialog = new FakeElement();
    const firstControl = new FakeElement();
    const fullscreenTrigger = new FakeElement();
    body.append(background, dialog);
    dialog.append(firstControl, fullscreenTrigger);
    dialog.focusables = [firstControl, fullscreenTrigger];

    const documentMock = { body, activeElement: fullscreenTrigger as any };
    const triggerFocus = vi.fn(() => { documentMock.activeElement = fullscreenTrigger; });
    fullscreenTrigger.focus = triggerFocus;
    const listeners = new Map<string, (event: KeyboardEvent) => void>();
    const windowMock = {
      addEventListener: vi.fn((type: string, listener: (event: KeyboardEvent) => void) => listeners.set(type, listener)),
      removeEventListener: vi.fn((type: string) => listeners.delete(type)),
    };
    vi.stubGlobal("document", documentMock);
    vi.stubGlobal("window", windowMock);
    vi.stubGlobal("HTMLElement", FakeElement);

    const close = vi.fn();
    cleanupDialog = registerDialog(
      dialog as unknown as HTMLElement,
      close,
      fullscreenTrigger as unknown as HTMLElement,
    );

    expect(background.getAttribute("inert")).toBe("");
    listeners.get("keydown")?.(keyEvent("Tab"));
    expect(documentMock.activeElement).toBe(firstControl);
    listeners.get("keydown")?.(keyEvent("Tab", true));
    expect(documentMock.activeElement).toBe(fullscreenTrigger);

    const escape = keyEvent("Escape");
    listeners.get("keydown")?.(escape);
    expect(close).toHaveBeenCalledTimes(1);
    expect(escape.preventDefault).toHaveBeenCalledTimes(1);
    expect(escape.stopImmediatePropagation).toHaveBeenCalledTimes(1);

    triggerFocus.mockClear();
    cleanupDialog();
    cleanupDialog = undefined;
    expect(background.getAttribute("inert")).toBeNull();
    expect(triggerFocus).toHaveBeenCalledTimes(1);
    expect(documentMock.activeElement).toBe(fullscreenTrigger);
  });
});
