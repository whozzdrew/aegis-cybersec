import type { HttpResult, ProbeResult } from "./types";

/**
 * A baseline holds the last conclusive value of every tracked fact. A lookup
 * that failed contributes nothing, so a flaky resolver or a timeout can never
 * look like a change on the target.
 */
export type Baseline = Record<string, string | string[]>;

export type Significance = "important" | "notable" | "routine";

export interface Change {
  field: string;
  title: string;
  significance: Significance;
  before: string | string[] | null;
  after: string | string[] | null;
}

const HEADERS = ["strict-transport-security", "content-security-policy", "x-frame-options", "x-content-type-options"];

export function facts(r: ProbeResult): Baseline {
  const b: Baseline = {};
  const { dns, tls } = r;
  if (dns.status === "nxdomain") b["dns.resolves"] = "no";
  if (dns.status === "ok") {
    b["dns.resolves"] = "yes";
    const failed = new Set(dns.failedTypes);
    if (!failed.has("A") && !failed.has("AAAA")) b["dns.address"] = [...dns.addresses, ...dns.blockedAddresses].sort();
    if (!failed.has("A")) b["dns.cname"] = dns.cnameChain;
    for (const t of ["NS", "MX", "TXT", "CAA"]) if (!failed.has(t)) b[`dns.${t.toLowerCase()}`] = dns.records[t] ?? [];
    if (dns.records.DMARC) b["dns.dmarc"] = dns.records.DMARC;
  }
  if (tls.status === "ok") {
    b["tls.open"] = "yes";
    if (tls.version) b["tls.version"] = tls.version;
    if (tls.certificate) {
      b["tls.certificate"] = tls.certificate.fingerprint;
      b["tls.issuer"] = tls.certificate.issuer;
      b["tls.names"] = tls.certificate.names;
      b["tls.expires"] = tls.certificate.notAfter;
    }
  } else if (tls.status === "refused") b["tls.open"] = "no";
  web(b, "http", r.http);
  web(b, "https", r.https);
  if (r.ports && r.ports.length > 0 && !r.ports.some((p) => p.status === "budget" || p.status === "error")) {
    b["ports.open"] = r.ports
      .filter((p) => p.status === "open")
      .map((p) => `${p.port}/${p.service}`)
      .sort();
  }
  return b;
}

function web(b: Baseline, scheme: string, h: HttpResult) {
  if (h.status === "refused" && scheme === "http") b["http.open"] = "no";
  // A 5xx is usually an incident, not a configuration change; its headers and
  // title belong to an error page.
  if (h.status !== "ok" || !h.statusCode) return;
  if (scheme === "http") b["http.open"] = "yes";
  b[`${scheme}.status`] = String(h.statusCode);
  if (h.statusCode >= 500) return;
  b[`${scheme}.location`] = h.location ?? "";
  if (scheme === "https" && h.statusCode < 300) {
    b["https.title"] = h.title ?? "";
    b["https.server"] = h.headers?.server?.join(", ") ?? "";
    for (const k of HEADERS) b[`https.header.${k}`] = h.headers?.[k]?.join(", ") ?? "";
  }
}

const same = (a: string | string[], b: string | string[]) => JSON.stringify(a) === JSON.stringify(b);
const list = (v: string | string[] | undefined) => (v === undefined ? [] : Array.isArray(v) ? v : [v]);

/** Compares only facts that are conclusive on both sides. */
export function diff(before: Baseline, after: Baseline): Change[] {
  const out: Change[] = [];
  const changed = (k: string) => {
    const a = before[k];
    const b = after[k];
    return a !== undefined && b !== undefined && !same(a, b);
  };
  const add = (field: string, title: string, significance: Significance) =>
    out.push({ field, title, significance, before: before[field] ?? null, after: after[field] ?? null });

  if (changed("dns.resolves")) {
    if (after["dns.resolves"] === "no") {
      add("dns.resolves", "Hostname stopped resolving", "important");
      return out; // everything else follows from this
    }
    add("dns.resolves", "Hostname resolves again", "important");
  }
  if (changed("dns.address")) {
    const near = sameNetworks(list(before["dns.address"]), list(after["dns.address"]));
    add(
      "dns.address",
      near ? "Addresses rotated within the same network" : "Addresses changed",
      near ? "routine" : "notable",
    );
  }
  if (changed("dns.cname")) add("dns.cname", "CNAME target changed", "important");
  if (changed("dns.ns")) add("dns.ns", "Name servers changed", "important");
  if (changed("dns.mx")) add("dns.mx", "Mail servers changed", "important");
  if (changed("dns.txt")) add("dns.txt", "TXT records changed", "notable");
  if (changed("dns.caa")) add("dns.caa", "CAA policy changed", "notable");
  if (changed("dns.dmarc")) add("dns.dmarc", "DMARC policy changed", "notable");

  if (changed("tls.open"))
    add("tls.open", after["tls.open"] === "yes" ? "Port 443 opened" : "Port 443 closed", "important");
  if (changed("tls.certificate")) {
    if (changed("tls.issuer")) add("tls.issuer", "Certificate reissued by a different authority", "important");
    else if (changed("tls.names")) add("tls.names", "Certificate now covers different names", "notable");
    else add("tls.expires", "Certificate renewed", "routine");
  }
  if (changed("tls.version")) add("tls.version", "Negotiated TLS version changed", "notable");

  if (changed("http.open"))
    add("http.open", after["http.open"] === "yes" ? "Port 80 opened" : "Port 80 closed", "important");
  for (const s of ["http", "https"]) {
    const S = s.toUpperCase();
    if (changed(`${s}.status`)) add(`${s}.status`, `${S} status changed`, "notable");
    if (changed(`${s}.location`)) add(`${s}.location`, `${S} redirect target changed`, "important");
  }
  if (changed("https.title")) add("https.title", "Page title changed", "routine");
  if (changed("https.server")) add("https.server", "Server header changed", "routine");
  for (const k of HEADERS) {
    const f = `https.header.${k}`;
    if (!changed(f)) continue;
    const verb = after[f] === "" ? "removed" : before[f] === "" ? "added" : "changed";
    add(f, `${k} header ${verb}`, verb === "removed" ? "important" : "notable");
  }
  if (changed("ports.open")) add("ports.open", "Open network ports changed", "important");
  return out;
}

/** CDN and load-balancer rotation: every new address shares a /24 or /48 with an old one. */
function sameNetworks(a: string[], b: string[]): boolean {
  const net = (ip: string) =>
    ip.includes(":") ? `6:${expand6(ip).slice(0, 3).join(":")}` : `4:${ip.split(".").slice(0, 3).join(".")}`;
  const known = new Set(a.map(net));
  return a.length > 0 && b.length > 0 && b.every((ip) => known.has(net(ip)));
}

function expand6(ip: string): string[] {
  const [head = "", tail] = ip.split("::");
  const h = head ? head.split(":") : [];
  if (tail === undefined) return h;
  const t = tail ? tail.split(":") : [];
  return [...h, ...Array<string>(Math.max(0, 8 - h.length - t.length)).fill("0"), ...t];
}
