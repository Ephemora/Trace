import { useEffect, useMemo, useRef } from "react";

const FOCUSABLE = "a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex='-1'])";

type DialogEntry = {
  element: HTMLElement;
  scrim: Element | null;
  close: () => void;
  previousFocus: HTMLElement | null;
};

const entries: DialogEntry[] = [];
const inertOriginals = new Map<Element, string | null>();
let listening = false;

function focusableElements(root: HTMLElement): HTMLElement[] {
  return Array.from(root.querySelectorAll<HTMLElement>(FOCUSABLE)).filter((element) =>
    !element.hasAttribute("disabled") && element.getAttribute("aria-hidden") !== "true",
  );
}

function focusFirst(entry: DialogEntry): void {
  const elements = focusableElements(entry.element);
  const explicit = elements.find((element) => element.hasAttribute("autofocus"));
  (explicit ?? elements[0] ?? entry.element).focus();
}

function associatedScrim(element: HTMLElement): Element | null {
  if (!element.classList.contains("drawer")) return null;
  const parent = element.parentElement;
  return parent ? Array.from(parent.children).find((child) => child.classList.contains("drawer-scrim")) ?? null : null;
}

function restoreInert(): void {
  for (const [element, original] of inertOriginals) {
    if (original === null) element.removeAttribute("inert");
    else element.setAttribute("inert", original);
  }
  inertOriginals.clear();
}

function inertBackground(entry: DialogEntry): void {
  let current: HTMLElement = entry.element;
  let parent = current.parentElement;
  while (parent) {
    for (const sibling of Array.from(parent.children)) {
      if (sibling === current || sibling === entry.scrim || sibling.contains(entry.element)) continue;
      if (!(sibling instanceof HTMLElement)) continue;
      if (!inertOriginals.has(sibling)) inertOriginals.set(sibling, sibling.getAttribute("inert"));
      sibling.setAttribute("inert", "");
    }
    if (parent === document.body) break;
    current = parent;
    parent = parent.parentElement;
  }
}

function syncInert(): void {
  restoreInert();
  const top = entries[entries.length - 1];
  if (top) inertBackground(top);
}

function onKeyDown(event: KeyboardEvent): void {
  const entry = entries[entries.length - 1];
  if (!entry) return;
  if (event.key === "Escape") {
    event.preventDefault();
    event.stopPropagation();
    event.stopImmediatePropagation();
    entry.close();
    return;
  }
  if (event.key !== "Tab") return;
  const elements = focusableElements(entry.element);
  if (!elements.length) {
    event.preventDefault();
    entry.element.focus();
    return;
  }
  const first = elements[0];
  const last = elements[elements.length - 1];
  const active = document.activeElement as HTMLElement | null;
  const inside = !!active && entry.element.contains(active);
  if (event.shiftKey && (active === first || !inside)) {
    event.preventDefault();
    last.focus();
  } else if (!event.shiftKey && (active === last || !inside)) {
    event.preventDefault();
    first.focus();
  }
}

export function registerDialog(element: HTMLElement, close: () => void, previousFocus?: HTMLElement | null): () => void {
  const active = document.activeElement;
  const entry: DialogEntry = {
    element,
    scrim: associatedScrim(element),
    close,
    previousFocus: previousFocus === undefined ? (active instanceof HTMLElement ? active : null) : previousFocus,
  };
  entries.push(entry);
  if (!listening) {
    window.addEventListener("keydown", onKeyDown, true);
    listening = true;
  }
  syncInert();
  if (!element.contains(document.activeElement)) focusFirst(entry);

  return () => {
    const index = entries.indexOf(entry);
    if (index < 0) return;
    entries.splice(index, 1);
    syncInert();
    if (entries.length === 0 && listening) {
      window.removeEventListener("keydown", onKeyDown, true);
      listening = false;
    }
    const top = entries[entries.length - 1];
    const previous = entry.previousFocus;
    if (previous?.isConnected && (!top || top.element.contains(previous))) previous.focus();
    else if (top && !top.element.contains(document.activeElement)) focusFirst(top);
  };
}

/** Shared modal/drawer focus trap, topmost Escape handling, inert background and focus return. */
export function useDialogFocus(ref: { current: HTMLElement | null }, onClose: () => void, active = true): void {
  const closeRef = useRef(onClose);
  closeRef.current = onClose;
  // Read the trigger during the active render, before React applies autoFocus to
  // the dialog's controls. The effect then only registers the already-captured target.
  const previousFocus = useMemo<HTMLElement | null>(() => {
    if (!active || typeof document === "undefined") return null;
    const activeElement = document.activeElement;
    return activeElement instanceof HTMLElement ? activeElement : null;
  }, [active]);
  useEffect(() => {
    if (!active || !ref.current) return;
    return registerDialog(ref.current, () => closeRef.current(), previousFocus);
  }, [active, ref, previousFocus]);
}
