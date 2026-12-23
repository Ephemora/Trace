import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { api, authRequiredHint, EXTERNAL_URL_ERROR_EVENT, isShell, onTokenChange, resetAuthRequired, subscribeEvents } from "./api";
import { translate } from "./i18n";
import type { Bootstrap, Exposure, Status, ToolCapability } from "./types";

export interface Toast { id: number; kind: "info" | "ok" | "error"; text: string; action?: { label: string; onClick: () => void } }

interface AppStore {
  boot: Bootstrap | null;
  status: Status | null;
  exposure: Exposure | null;
  /** true when the last /exposure request failed — pages must show an error state instead of skeletons */
  exposureError: boolean;
  bootError: string | null;
  statusError: string | null;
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

function errorMessage(e: unknown): string {
  return e instanceof Error && e.message ? e.message : String(e);
}

export function StoreProvider({ children }: { children: ReactNode }) {
  const [boot, setBoot] = useState<Bootstrap | null>(null);
  const [exposure, setExposure] = useState<Exposure | null>(null);
  const [exposureError, setExposureError] = useState(false);
  const [bootError, setBootError] = useState<string | null>(null);
  const [statusError, setStatusError] = useState<string | null>(null);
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
      setBootError(null);
      setConnected(true);
    } catch (e) {
      setBootError(errorMessage(e));
      setConnected(false);
    }
  }, []);

  const refreshExposure = useCallback(async () => {
    try { setExposure(await api.exposure()); setExposureError(false); }
    catch { setExposure(null); setExposureError(true); }
  }, []);

  const refreshStatus = useCallback(async () => {
    try {
      const s = await api.status();
      setBoot((b) => (b ? { ...b, status: s, sources: s.sources } : b));
      setStatusError(null);
      setConnected(true);
    } catch (e) {
      setStatusError(errorMessage(e));
      setConnected(false);
    }
  }, []);

  const toast = useCallback((text: string, kind: Toast["kind"] = "info", action?: Toast["action"]) => {
    const id = seq.current++;
    setToasts((t) => [...t.slice(-3), { id, kind, text, action }]);
    window.setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), kind === "error" ? 7000 : action ? 6000 : 3600);
  }, []);
  const dismissToast = useCallback((id: number) => setToasts((t) => t.filter((x) => x.id !== id)), []);

  useEffect(() => {
    const onExternalError = (event: Event) => {
      const url = (event as CustomEvent<string>).detail || "unknown URL";
      toast(translate("ui.externalUrlError", { url }), "error");
    };
    window.addEventListener(EXTERNAL_URL_ERROR_EVENT, onExternalError);
    return () => window.removeEventListener(EXTERNAL_URL_ERROR_EVENT, onExternalError);
  }, [toast]);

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

  // a fresh token arrived from the desktop shell injection: clear the 401 latch,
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
        setStatusError(null);
        setConnected(true);
        setBoot((b) => {
          if (b && JSON.stringify(b.status) === JSON.stringify(s)) return b; // unchanged → no re-render
          return b ? { ...b, status: s, sources: s.sources } : b;
        });
      } catch (e) { setStatusError(errorMessage(e)); setConnected(false); }
    };
    const first = window.setTimeout(run, 1500);
    const iv = window.setInterval(run, isShell() ? 5000 : 4000);
    const onVisible = () => { if (!document.hidden) run(); };
    document.addEventListener("visibilitychange", onVisible);
    return () => { alive = false; clearTimeout(first); clearInterval(iv); document.removeEventListener("visibilitychange", onVisible); };
  }, [session]);

  // engine event stream (SSE) — refresh bootstrap and bump pages on data changes.
  // fetch-based stream (header auth, see subscribeEvents): no reconnect while
  // it 401s (token missing), which would hammer the engine; onTokenChange
  // re-runs this effect when a fresh token arrives.
  useEffect(() => {
    const controller = new AbortController();
    let closed = false;
    let timer: number | undefined;
    const connect = () => {
      if (closed || authRequiredHint()) return;
      subscribeEvents(controller.signal, (data) => {
        sseAlive.current = true;
        let kind = data;
        try { kind = JSON.parse(data).kind ?? data; } catch { /* plain */ }
        if (kind === "status") refreshStatus();
        else if (kind === "ping") { /* keep-alive */ }
        else {
          refreshBoot();
          refreshExposure();
          bump();
        }
      }, () => { sseAlive.current = true; }).catch(() => {
        // Aborted (unmount) or stream failed: the poll takes over again;
        // reconnect after 3s unless the engine rejected the token.
        if (closed || controller.signal.aborted || authRequiredHint()) return;
        sseAlive.current = false;
        timer = window.setTimeout(connect, 3000);
      });
    };
    connect();
    return () => { closed = true; sseAlive.current = false; controller.abort(); if (timer) clearTimeout(timer); };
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
    boot, status: boot?.status ?? null, exposure, exposureError, bootError, statusError, tools: boot?.tools ?? [], connected, tick,
    refreshBoot, refreshExposure, refreshStatus, bump, toasts, toast, dismissToast, theme, setTheme,
  }), [boot, exposure, exposureError, bootError, statusError, connected, tick, refreshBoot, refreshExposure, refreshStatus, bump, toasts, toast, dismissToast, theme, setTheme]);

  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export interface AsyncState<T> {
  data: T | null;
  loading: boolean;
  error: string | null;
  /** True when an older payload is retained instead of a fresh result. */
  stale: boolean;
  reload: () => void;
  setData: (v: T | null) => void;
}

/**
 * Run an async loader with request-specific loading/error state.
 *
 * Dependency changes clear the previous result by default, and a failed initial
 * request never looks like a successful empty/zero state. Background refresh
 * failures retain the last good payload and mark it stale. `keepData: true`
 * additionally retains older data across dependency changes; callers should
 * surface the `stale` flag with a "not refreshed" message.
 */
export function useAsync<T>(fn: (signal: AbortSignal) => Promise<T>, deps: unknown[], opts?: { tick?: boolean; pollMs?: number; keepData?: boolean }): AsyncState<T> {
  const { tick } = useStore();
  const [data, setData] = useState<T | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [stale, setStale] = useState(false);
  const [nonce, setNonce] = useState(0);
  const fnRef = useRef(fn);
  fnRef.current = fn;
  const dataRef = useRef<T | null>(data);
  dataRef.current = data;
  const previousDeps = useRef<unknown[]>(deps);
  const depsChanged = previousDeps.current.length !== deps.length || deps.some((value, i) => !Object.is(value, previousDeps.current[i]));
  const keepData = opts?.keepData === true;
  const tickOn = opts?.tick !== false ? tick : 0;
  const loadingRef = useRef(true);
  const pendingRefreshRef = useRef(false);
  const refreshScheduledRef = useRef(false);
  const lastTickRef = useRef(tickOn);
  const lastTickRefreshRef = useRef(0);

  // A tick or poll is a refresh request, not a reason to cancel the request
  // that is already loading the initial data. Only an explicit manual reload is
  // queued; background events are skipped while a request is in flight. This
  // prevents both skeleton starvation and an unbounded refresh chain.
  const requestRefresh = useCallback((reason: "manual" | "tick" | "poll" = "manual") => {
    if (refreshScheduledRef.current) return;
    if (loadingRef.current) {
      if (reason === "manual") pendingRefreshRef.current = true;
      return;
    }
    if (reason === "tick") {
      const now = Date.now();
      if (now - lastTickRefreshRef.current < 1000) return;
      lastTickRefreshRef.current = now;
    }
    refreshScheduledRef.current = true;
    loadingRef.current = true;
    setNonce((n) => n + 1);
  }, []);

  useEffect(() => {
    const ac = new AbortController();
    let alive = true;
    const changed = depsChanged;
    previousDeps.current = deps;
    refreshScheduledRef.current = false;
    if (changed) {
      pendingRefreshRef.current = false;
      if (!keepData) {
        dataRef.current = null;
        setData(null);
      }
      setStale(keepData && dataRef.current !== null);
    }
    loadingRef.current = true;
    setLoading(true);
    setError(null);
    fnRef.current(ac.signal)
      .then((d) => {
        if (!alive) return;
        dataRef.current = d;
        setData(d);
        loadingRef.current = false;
        setLoading(false);
        setError(null);
        setStale(false);
      })
      .catch((e: any) => {
        if (!alive) return;
        if (e?.name === "AbortError") {
          loadingRef.current = false;
          setLoading(false);
          return;
        }
        const message = e?.message ? String(e.message) : String(e);
        setError(message);
        loadingRef.current = false;
        setLoading(false);
        const hadData = dataRef.current !== null;
        if (changed || !hadData) {
          if (!keepData) {
            dataRef.current = null;
            setData(null);
          }
          setStale(keepData && dataRef.current !== null);
        } else {
          // A background refresh failure must not erase the last good payload.
          // Dependency changes retain their explicit keepData/clear contract.
          setStale(true);
        }
      });
    return () => { alive = false; ac.abort(); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, nonce]);

  // Run a coalesced refresh only after the active request has finished. The
  // main effect still aborts on real dependency changes and unmount.
  useEffect(() => {
    if (!loading && pendingRefreshRef.current) {
      pendingRefreshRef.current = false;
      requestRefresh("manual");
    }
  }, [loading, requestRefresh]);

  useEffect(() => {
    if (lastTickRef.current === tickOn) return;
    lastTickRef.current = tickOn;
    if (opts?.tick !== false) requestRefresh("tick");
  }, [tickOn, opts?.tick, requestRefresh]);

  useEffect(() => {
    if (!opts?.pollMs) return;
    const iv = window.setInterval(() => {
      // skip while the engine answers 401 (token missing) — onTokenChange restarts data flows
      if (authRequiredHint()) return;
      requestRefresh("poll");
    }, opts.pollMs);
    return () => clearInterval(iv);
  }, [opts?.pollMs, requestRefresh]);

  const reload = useCallback(() => requestRefresh("manual"), [requestRefresh]);
  const updateData = useCallback((v: T | null) => { dataRef.current = v; setData(v); }, []);
  return { data, loading, error, stale, reload, setData: updateData };
}
