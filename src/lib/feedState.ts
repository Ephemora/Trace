import { buildQuery } from "./router";

export const FEED_PAGE_SIZE = 50;
/** Keep URL-driven requests inside a bounded, backend-safe range. */
export const MAX_FEED_PAGE = 1_000_000;

/** Parse a feed page deep link without allowing malformed or overflowing values. */
export function feedPageParam(value: string | undefined): number {
  if (!value) return 1;
  const page = Number(value);
  return Number.isSafeInteger(page) && page >= 1 && page <= MAX_FEED_PAGE ? page : 1;
}

/** Explicit URL values always win over the recipient's localStorage fallback. */
export function hidePatchesParam(value: string | undefined, fallback: boolean): boolean {
  if (value === "true" || value === "1") return true;
  if (value === "false" || value === "0") return false;
  return fallback;
}

/** Keep both explicit states in copied URLs; neither depends on localStorage. */
export function hidePatchesQuery(value: boolean): "true" | "false" {
  return value ? "true" : "false";
}

/** A feed row link carries the complete list context for copy/open-in-new-tab. */
export function feedItemHref(id: string, query: Record<string, string>): string {
  const { item: _previousItem, ...listQuery } = query;
  return `/feed${buildQuery({ ...listQuery, item: id })}`;
}
