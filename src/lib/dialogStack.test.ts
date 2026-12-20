import { afterEach, describe, expect, it, vi } from "vitest";

class FakeElement {
  children: FakeElement[] = [];
  parentElement: FakeElement | null = null;
  focusables: FakeElement[] = [];
  isConnected = true;
  classes: Set<string>;
  classList: { contains: (name: string) => boolean };
  private attributes = new Map<string, string>();

  constructor(_name: string, classes: string[] = []) {
    this.classes = new Set(classes);
    this.classList = { contains: (name) => this.classes.has(name) };
  }
  append(...children: FakeElement[]) {
    for (const child of children) { child.parentElement = this; this.children.push(child); }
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
    key, shiftKey,
    preventDefault: vi.fn(), stopPropagation: vi.fn(), stopImmediatePropagation: vi.fn(),
  } as unknown as KeyboardEvent;
}

describe("dialog stack", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("traps only the top dialog, marks the background inert and restores focus", async () => {
    const body = new FakeElement("body");
    const documentMock = { body, activeElement: null as any };
    const listeners = new Map<string, (event: KeyboardEvent) => void>();
    const windowMock = {
      addEventListener: vi.fn((type: string, listener: (event: KeyboardEvent) => void) => listeners.set(type, listener)),
      removeEventListener: vi.fn((type: string) => listeners.delete(type)),
    };
    vi.stubGlobal("document", documentMock);
    vi.stubGlobal("window", windowMock);
    vi.stubGlobal("HTMLElement", FakeElement);
    vi.resetModules();
    const { registerDialog } = await import("./dialogStack");
    const html = (element: FakeElement) => element as unknown as HTMLElement;

    const trigger = new FakeElement("trigger");
    const background = new FakeElement("background");
    background.append(trigger);
    const drawerButton = new FakeElement("drawer-button");
    const drawer = new FakeElement("drawer", ["drawer"]);
    drawer.focusables = [drawerButton];
    drawer.append(drawerButton);
    const cancel = new FakeElement("cancel");
    const confirm = new FakeElement("confirm");
    const modal = new FakeElement("modal");
    modal.focusables = [cancel, confirm];
    modal.append(cancel, confirm);
    body.append(background, drawer, modal);
    documentMock.activeElement = trigger;

    const closeDrawer = vi.fn();
    const closeConfirm = vi.fn();
    const unregisterDrawer = registerDialog(html(drawer), closeDrawer);
    expect(background.getAttribute("inert")).toBe("");
    const unregisterConfirm = registerDialog(html(modal), closeConfirm);
    expect(drawer.getAttribute("inert")).toBe("");

    documentMock.activeElement = confirm;
    listeners.get("keydown")?.(keyEvent("Tab"));
    expect(documentMock.activeElement).toBe(cancel);
    listeners.get("keydown")?.(keyEvent("Tab", true));
    expect(documentMock.activeElement).toBe(confirm);

    listeners.get("keydown")?.(keyEvent("Escape"));
    expect(closeConfirm).toHaveBeenCalledTimes(1);
    expect(closeDrawer).not.toHaveBeenCalled();
    unregisterConfirm();
    expect(drawer.getAttribute("inert")).toBeNull();
    expect(documentMock.activeElement).toBe(drawerButton);

    listeners.get("keydown")?.(keyEvent("Escape"));
    expect(closeDrawer).toHaveBeenCalledTimes(1);
    unregisterDrawer();
    expect(background.getAttribute("inert")).toBeNull();
    expect(documentMock.activeElement).toBe(trigger);
  });
});
