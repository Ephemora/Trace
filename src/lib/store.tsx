import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { api, authRequiredHint, isShell, onTokenChange, resetAuthRequired, sseUrl } from "./api";
import type { Bootstrap, Exposure, Status, ToolCapability } from "./types";

export interface Toast { id: number; kind: "info" | "ok" | "error"; text: string; action?: { label: string; onClick: () => void } }

interface AppStore {
  boot: Bootstrap | null;
  status: Status | null;
  exposure: Exposure | null;
  /** true when the last /exposure request failed — pages must show an error state instead of skeletons */
  exposureError: boolean;
  tools: ToolCapability[];
  connected: boolean;
  /** increments whenever the engine reports new data, so pages can refresh */
  tick: number;
  refreshBoot: () => Promise<void>;
  refreshExposure: () => Promise<void>;
  refreshStatus: () => Promise<void>;
  bump: () => void;
  toasts: Toast[];
  toast: (text: string, kind?: Toast["kind"], action?: Toast["action"]) => void;
  dismissToast: (id: number) => void;
  theme: "system" | "light" | "dark";
  setTheme: (t: "system" | "light" | "dark") => void;
}

const Ctx = createContext<AppStore | null>(null);

export function useStore(): AppStore {
  const s = useContext(Ctx);
  if (!s) throw new Error("store missing");
  return s;
}

function applyTheme(t: "system" | "light" | "dark") {
  const root = document.documentElement;
  const dark = t === "dark" || (t === "system" && window.matchMedia("(prefers-color-scheme: dark)").matches);
  root.dataset.theme = dark ? "dark" : "light";
}

export function StoreProvider({ children }: { children: ReactNode }) {
  const [boot, setBoot] = useState<Bootstrap | null>(null);
  const [exposure, setExposure] = useState<Exposure | null>(null);
  const [exposureError, setExposureError] = useState(false);
  const [connected, setConnected] = useState(true);
  const [tick, setTick] = useState(0);
  const [toasts, setToasts] = useState<Toast[]>([]);
  const [theme, setThemeState] = useState<"system" | "light" | "dark">(() => (localStorage.getItem("ephemora.theme") as any) || "system");
  const [session, setSession] = useState(0);
  const seq = useRef(1);
  // liveness of the SSE event stream: the periodic poll below is only a fallback,
  // so it can idle (slow + skipped while hidden) whenever the stream is delivering
  const sseAlive = useRef(false);

  const bump = useCallback(() => setTick((t) => t + 1), []);

  const refreshBoot = useCallback(async () => {
    try {
      const b = await api.bootstrap();
      setBoot(b);
      setConnected(true);
    } catch {
      setConnected(false);
    }
  }, []);

  const refreshExposure = useCallback(async () => {
    try { setExposure(await api.exposure()); setExposureError(false); } catch { setExposureError(true); }
  }, []);

  const refreshStatus = useCallback(async () => {
    try {
      const s = await api.status();
      setBoot((b) => (b ? { ...b, status: s, sources: s.sources } : b));
      setConnected(true);
    } catch { setConnected(false); }
  }, []);

  const toast = useCallback((text: string, kind: Toast["kind"] = "info", action?: Toast["action"]) => {
    const id = seq.current++;
    setToasts((t) => [...t.slice(-3), { id, kind, text, action }]);
    window.setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), kind === "error" ? 7000 : action ? 6000 : 3600);
  }, []);
  const dismissToast = useCallback((id: number) => setToasts((t) => t.filter((x) => x.id !== id)), []);

  const setTheme = useCallback((t: "system" | "light" | "dark") => {
    setThemeState(t);
    localStorage.setItem("ephemora.theme", t);
    applyTheme(t);
  }, []);

  useEffect(() => {
    applyTheme(theme);
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const on = () => { if ((localStorage.getItem("ephemora.theme") as any) === "system" || !localStorage.getItem("ephemora.theme")) applyTheme("system"); };
    mq.addEventListener("change", on);
    return () => mq.removeEventListener("change", on);
  }, [theme]);

  // a fresh token arrived (desktop shell startup / ?token= URL): clear the 401 latch,
  // restart boot queries and let effects below re-subscribe with the new token
  useEffect(() => {
    onTokenChange(() => {
      resetAuthRequired();
      setSession((s) => s + 1);
      refreshBoot();
      refreshExposure();
      bump();
    });
  }, [refreshBoot, refreshExposure, bump]);

  // initial load + polling fallback
  useEffect(() => {
    refreshBoot();
    refreshExposure();
    const port = () => window.addEventListener("ephemora-port", refreshBoot);
    port();
    return () => window.removeEventListener("ephemora-port", refreshBoot);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // periodic light refresh: status always; bootstrap/exposure when engine data changes.
  // This poll is the FALLBACK for the SSE stream below: while SSE is connected it is
  // throttled to one run per 15s, hidden tabs skip runs entirely (resumed on focus),
  // and identical statuses no longer re-render the whole tree. Paused while the
  // server keeps answering 401 (token missing) so failed requests don't loop
  // forever — onTokenChange resumes it when a fresh token arrives.
  useEffect(() => {
    let alive = true;
    let lastRun = 0;
    const run = async () => {
      if (!alive || document.hidden) return;
      // throttle while the event stream is delivering (poll is just a safety net)
      if (sseAlive.current && Date.now() - lastRun < 15000) return;
      lastRun = Date.now();
      // Token missing: the API is effectively unreachable — flip connected off so
      // <AuthHint/> shows instead of silently empty pages (resumes via onTokenChange).
      if (authRequiredHint()) { setConnected(false); return; }
      try {
        const s = await api.status();
        if (!alive) return;
        setConnected(true);
        setBoot((b) => {
          if (b && JSON.stringify(b.status) === JSON.stringify(s)) return b; // unchanged → no re-render
          return b ? { ...b, status: s, sources: s.sources } : b;
        });
      } catch { setConnected(false); }
    };
    const first = window.setTimeout(run, 1500);
    const iv = window.setInterval(run, isShell() ? 5000 : 4000);
    const onVisible = () => { if (!document.hidden) run(); };
    document.addEventListener("visibilitychange", onVisible);
    return () => { alive = false; clearTimeout(first); clearInterval(iv); document.removeEventListener("visibilitychange", onVisible); };
  }, [session]);

  // engine event stream (SSE) — refresh bootstrap and bump pages on data changes.
  // No reconnect while the stream 401s (token missing): EventSource retries on its
  // own and would hammer the engine forever; onTokenChange re-runs this effect.
  useEffect(() => {
    let es: EventSource | null = null;
    let closed = false;
    let timer: number | undefined;
    const connect = () => {
      if (closed || authRequiredHint()) return;
      try {
        es = new EventSource(sseUrl());
        es.onopen = () => { sseAlive.current = true; };
        es.onmessage = (ev) => {
          sseAlive.current = true;
          let kind = ev.data;
          try { kind = JSON.parse(ev.data).kind ?? ev.data; } catch { /* plain */ }
          if (kind === "status") refreshStatus();
          else if (kind === "ping") { /* keep-alive */ }
          else {
            refreshBoot();
            refreshExposure();
            bump();
          }
        };
        es.onerror = () => {
          es?.close();
          es = null;
          sseAlive.current = false; // poll takes over again until the stream is back
          if (!closed && !authRequiredHint()) timer = window.setTimeout(connect, 3000);
        };
      } catch { /* no SSE in this env */ }
    };
    connect();
    return () => { closed = true; sseAlive.current = false; es?.close(); if (timer) clearTimeout(timer); };
  }, [refreshBoot, refreshExposure, refreshStatus, bump, session]);

  // desktop shell events
  useEffect(() => {
    let offs: (() => void)[] = [];
    (async () => {
      const { onShellEvent } = await import("./api");
      offs.push(await onShellEvent<Status>("ephemora://status", (s) => {
        setBoot((b) => (b ? { ...b, status: s } : b));
      }));
    })();
    return () => offs.forEach((f) => f());
  }, []);

  const value = useMemo<AppStore>(() => ({
    boot, status: boot?.status ?? null, exposure, exposureError, tools: boot?.tools ?? [], connected, tick,
    refreshBoot, refreshExposure, refreshStatus, bump, toasts, toast, dismissToast, theme, setTheme,
  }), [boot, exposure, exposureError, connected, tick, refreshBoot, refreshExposure, refreshStatus, bump, toasts, toast, dismissToast, theme, setTheme]);

  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

/** Run an async loader with loading/error state; re-runs on `deps` and when the app tick changes. */
export function useAsync<T>(fn: (signal: AbortSignal) => Promise<T>, deps: unknown[], opts?: { tick?: boolean; pollMs?: number }): { data: T | null; loading: boolean; error: string | null; reload: () => void; setData: (v: T | null) => void } {
  const { tick } = useStore();
  const [data, setData] = useState<T | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [nonce, setNonce] = useState(0);
  const fnRef = useRef(fn);
  fnRef.current = fn;
  const tickOn = opts?.tick !== false ? tick : 0;

  useEffect(() => {
    const ac = new AbortController();
    let alive = true;
    setLoading(true);
    setError(null);
    fnRef.current(ac.signal)
      .then((d) => { if (alive) { setData(d); setLoading(false); } })
      .catch((e: any) => {
        if (!alive) return;
        if (e?.name === "AbortError") return;
        setError(e?.message ? String(e.message) : String(e));
        setLoading(false);
      });
    return () => { alive = false; ac.abort(); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, tickOn, nonce]);

  useEffect(() => {
    if (!opts?.pollMs) return;
    const iv = window.setInterval(() => {
      // skip while the engine answers 401 (token missing) — onTokenChange restarts data flows
      if (authRequiredHint()) return;
      setNonce((n) => n + 1);
    }, opts.pollMs);
    return () => clearInterval(iv);
  }, [opts?.pollMs]);

  const reload = useCallback(() => setNonce((n) => n + 1), []);
  return { data, loading, error, reload, setData };
}
