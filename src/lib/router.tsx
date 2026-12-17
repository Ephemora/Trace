import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";

export interface Route {
  path: string;               // "/feed", "/findings/:id"
  params: Record<string, string>;
  query: Record<string, string>;
  href: string;
}

function parseHash(): Route {
  const raw = window.location.hash.replace(/^#/, "") || "/";
  const [pathPart, queryPart] = raw.split("?");
  const path = pathPart.startsWith("/") ? pathPart : "/" + pathPart;
  const query: Record<string, string> = {};
  if (queryPart) for (const [k, v] of new URLSearchParams(queryPart)) query[k] = v;
  return { path, params: {}, query, href: raw };
}

const Ctx = createContext<Route>({ path: "/", params: {}, query: {}, href: "/" });

export function RouterProvider({ children }: { children: ReactNode }) {
  const [route, setRoute] = useState<Route>(parseHash);
  useEffect(() => {
    const on = () => setRoute(parseHash());
    window.addEventListener("hashchange", on);
    if (!window.location.hash) window.history.replaceState(null, "", "#/");
    return () => window.removeEventListener("hashchange", on);
  }, []);
  return <Ctx.Provider value={route}>{children}</Ctx.Provider>;
}

export function useRoute() { return useContext(Ctx); }

export function navigate(to: string, opts?: { replace?: boolean }) {
  const target = to.startsWith("#") ? to : "#" + (to.startsWith("/") ? to : "/" + to);
  if (window.location.hash === target) return;
  if (opts?.replace) window.history.replaceState(null, "", target);
  else window.location.hash = target;
  if (opts?.replace) window.dispatchEvent(new HashChangeEvent("hashchange"));
}

export function useNavigate() { return useCallback((to: string, opts?: { replace?: boolean }) => navigate(to, opts), []); }

/** Match a path template like "/assets/:id" against the current route. */
export function matchRoute(path: string, template: string): Record<string, string> | null {
  const a = path.split("/").filter(Boolean);
  const b = template.split("/").filter(Boolean);
  if (a.length !== b.length) return null;
  const params: Record<string, string> = {};
  for (let i = 0; i < b.length; i++) {
    if (b[i].startsWith(":")) params[b[i].slice(1)] = decodeURIComponent(a[i]);
    else if (b[i] !== a[i]) return null;
  }
  return params;
}

export function buildQuery(q: Record<string, string | number | undefined | null | false>): string {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(q)) {
    if (v === undefined || v === null || v === "" || v === false) continue;
    p.set(k, String(v));
  }
  const s = p.toString();
  return s ? `?${s}` : "";
}

export function useQueryState() {
  const r = useRoute();
  const set = useCallback((patch: Record<string, string | number | undefined | null | false>, opts?: { replace?: boolean }) => {
    const next = { ...r.query } as Record<string, string>;
    for (const [k, v] of Object.entries(patch)) {
      if (v === undefined || v === null || v === "" || v === false) delete next[k];
      else next[k] = String(v);
    }
    navigate(r.path + buildQuery(next), { replace: opts?.replace ?? true });
  }, [r.path, r.query]);
  return [r.query, set] as const;
}

export function Link({ to, children, className, title, onClick, style }: { to: string; children: ReactNode; className?: string; title?: string; onClick?: (e: React.MouseEvent) => void; style?: React.CSSProperties }) {
  return (
    <a href={"#" + (to.startsWith("/") ? to : "/" + to)} className={className} title={title} style={style} onClick={(e) => { onClick?.(e); if (e.defaultPrevented) return; }}>
      {children}
    </a>
  );
}

export function useHashParams() { return useMemo(() => parseHash(), []); }
