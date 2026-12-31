import { lookup as dnsLookup } from "node:dns";
import http from "node:http";
import https from "node:https";
import { BlockList, isIP, type LookupFunction } from "node:net";

// Keep in step with prober/internal/netguard; both run spec/address-vectors.json.
// BlockList applies the IPv4 rules to IPv4-mapped IPv6 addresses by itself. A rule
// for ::ffff:0:0/96 would also match every plain IPv4 address.
const blocked = new BlockList();
for (const [net, bits] of [
  ["0.0.0.0", 8],
  ["10.0.0.0", 8],
  ["100.64.0.0", 10],
  ["127.0.0.0", 8],
  ["169.254.0.0", 16],
  ["172.16.0.0", 12],
  ["192.0.0.0", 24],
  ["192.0.2.0", 24],
  ["192.88.99.0", 24],
  ["192.168.0.0", 16],
  ["198.18.0.0", 15],
  ["198.51.100.0", 24],
  ["203.0.113.0", 24],
  ["224.0.0.0", 4],
  ["240.0.0.0", 4],
] as const)
  blocked.addSubnet(net, bits, "ipv4");
for (const [net, bits] of [
  ["::", 96],
  ["64:ff9b::", 96],
  ["64:ff9b:1::", 48],
  ["100::", 64],
  ["2001::", 23],
  ["2001:db8::", 32],
  ["2002::", 16],
  ["fc00::", 7],
  ["fe80::", 10],
  ["fec0::", 10],
  ["ff00::", 8],
] as const)
  blocked.addSubnet(net, bits, "ipv6");

export function addressAllowed(ip: string, allowCidrs: string): boolean {
  const clean = ip.split("%")[0] ?? "";
  const ver = isIP(clean);
  if (ver === 0) return false;
  const family = ver === 6 ? "ipv6" : "ipv4";
  const allow = new BlockList();
  for (const c of allowCidrs
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean)) {
    const [net = "", bits = ""] = c.split("/");
    const netVer = isIP(net);
    const prefix = Number(bits);
    if (netVer === 0 || !Number.isInteger(prefix)) continue;
    allow.addSubnet(net, prefix, netVer === 6 ? "ipv6" : "ipv4");
  }
  return allow.check(clean, family) || !blocked.check(clean, family);
}

/**
 * Sends JSON to a user-supplied URL. The address is checked at connection time,
 * so neither a literal IP nor a DNS answer can point Aegis at internal services.
 */
export function postJson(
  url: string,
  body: string,
  headers: Record<string, string>,
  allowCidrs: string,
): Promise<void> {
  const u = new URL(url);
  if (u.protocol !== "https:" && u.protocol !== "http:")
    return Promise.reject(new Error("Only http and https webhook URLs are supported."));
  const host = u.hostname.replace(/^\[|\]$/g, "");
  const refuse = () =>
    new Error("The webhook address is private or reserved. Add it to AEGIS_WEBHOOK_ALLOW_CIDRS to allow it.");
  if (isIP(host.split("%")[0] ?? "") && !addressAllowed(host, allowCidrs)) return Promise.reject(refuse());
  const lookup: LookupFunction = (name, opts, cb) =>
    dnsLookup(name, { ...opts, all: true }, (err, found) => {
      if (err) return cb(err, "", 0);
      const ok = found.filter((a) => addressAllowed(a.address, allowCidrs));
      const first = ok[0];
      if (!first) return cb(refuse(), "", 0);
      if (opts.all) (cb as unknown as (e: null, a: typeof ok) => void)(null, ok);
      else cb(null, first.address, first.family);
    });
  return new Promise((resolve, reject) => {
    const req = (u.protocol === "https:" ? https : http).request(
      u,
      {
        method: "POST",
        lookup,
        timeout: 10_000,
        headers: {
          "content-type": "application/json",
          "content-length": Buffer.byteLength(body),
          "user-agent": "Aegis",
          ...headers,
        },
      },
      (res) => {
        res.resume();
        const code = res.statusCode ?? 0;
        code >= 200 && code < 300 ? resolve() : reject(new Error(`The endpoint answered ${code}.`));
      },
    );
    req.on("timeout", () => req.destroy(new Error("The endpoint did not answer within 10 seconds.")));
    req.on("error", reject);
    req.end(body);
  });
}
