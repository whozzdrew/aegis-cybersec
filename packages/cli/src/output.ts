/** Bidirectional overrides can make a hostname read differently from what it is. */
const BIDI = "\\u061c\\u200e\\u200f\\u2028\\u2029\\u202a-\\u202e\\u2066-\\u2069";
const UNSAFE = new RegExp(`[\\u0000-\\u001f\\u007f-\\u009f${BIDI}]`, "g");
const UNSAFE_IN_JSON = new RegExp(`[\\u007f-\\u009f${BIDI}]`, "g");

/**
 * Page titles, headers and DNS records come from the monitored host, so any
 * string from the server may carry escape sequences aimed at this terminal.
 */
export const clean = (v: unknown) =>
  String(v ?? "")
    .replace(/[\t\r\n]+/g, " ")
    .replace(UNSAFE, "");

/** JSON.stringify escapes C0 controls only. The rest are escaped here, which loses nothing. */
export const toJson = (v: unknown) =>
  JSON.stringify(v, null, 2).replace(UNSAFE_IN_JSON, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`);

export function table(head: string[], rows: unknown[][], empty: string): string {
  if (rows.length === 0) return empty;
  const cells = [head, ...rows].map((r) => r.map((c) => clean(c) || "-"));
  const width = head.map((_, i) => Math.max(...cells.map((r) => (r[i] ?? "").length)));
  return cells
    .map((r) =>
      r
        .map((c, i) => (i === r.length - 1 ? c : c.padEnd(width[i] ?? 0)))
        .join("  ")
        .trimEnd(),
    )
    .join("\n");
}

/** Label and value pairs, one per line. */
export const pairs = (rows: [string, unknown][]) => {
  const w = Math.max(...rows.map(([k]) => k.length));
  return rows.map(([k, v]) => `${k.padEnd(w)}  ${clean(v) || "-"}`).join("\n");
};

/** UTC, to the minute. */
export const when = (v: unknown) => (typeof v === "string" && v ? `${v.slice(0, 16).replace("T", " ")}Z` : "");

export const value = (v: unknown) =>
  v === null || v === undefined || v === "" ? "(none)" : Array.isArray(v) ? v.join(", ") || "(none)" : String(v);
