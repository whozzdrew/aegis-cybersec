const rtf = new Intl.RelativeTimeFormat("en", { numeric: "auto" });
const UNITS: [Intl.RelativeTimeFormatUnit, number][] = [
  ["year", 31_536_000],
  ["month", 2_592_000],
  ["week", 604_800],
  ["day", 86_400],
  ["hour", 3600],
  ["minute", 60],
];

export function relative(iso: string, now = Date.now()) {
  const s = (Date.parse(iso) - now) / 1000;
  for (const [u, n] of UNITS) if (Math.abs(s) >= n) return rtf.format(Math.trunc(s / n), u);
  return s > 0 ? "in a moment" : "just now";
}
export const dateTime = (iso: string) =>
  new Date(iso).toLocaleString("en-GB", { dateStyle: "medium", timeStyle: "short" });
export const date = (iso: string) => new Date(iso).toLocaleDateString("en-GB", { dateStyle: "medium" });
export const daysUntil = (iso: string) => Math.floor((Date.parse(iso) - Date.now()) / 86_400_000);
export const plural = (n: number, one: string, many = `${one}s`) => `${n.toLocaleString("en")} ${n === 1 ? one : many}`;
export const cap = (s: string) => s.charAt(0).toUpperCase() + s.slice(1).replace(/_/g, " ");
export function duration(from: string | null, to: string | null) {
  if (!from || !to) return "–";
  const s = Math.round((Date.parse(to) - Date.parse(from)) / 1000);
  return s < 60 ? `${s} s` : `${Math.floor(s / 60)} min ${s % 60} s`;
}
/** "CN=R11,O=Let's Encrypt,C=US" → "Let's Encrypt" */
export const issuerName = (dn: string) =>
  /(?:^|,)O=((?:\\.|[^,])+)/.exec(dn)?.[1]?.replace(/\\/g, "") ?? /CN=([^,]+)/.exec(dn)?.[1] ?? dn;
export const words = (s: FormDataEntryValue | null) =>
  String(s ?? "")
    .split(/[\s,]+/)
    .filter(Boolean);
