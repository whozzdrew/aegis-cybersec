import { domainToASCII } from "node:url";
import { parse } from "tldts";

/** Mirror of prober/internal/scope. Both run spec/scope-vectors.json. */
export interface Scope {
  root: string;
  subdomains: boolean;
  exclude: string[];
}

export function isHostname(s: string): boolean {
  if (s.length === 0 || s.length > 253) return false;
  const labels = s.split(".");
  if (labels.length < 2) return false;
  if (!labels.every((l) => /^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$/.test(l))) return false;
  return !/^\d+$/.test(labels.at(-1) as string);
}

export const isWithin = (host: string, root: string) => host === root || host.endsWith(`.${root}`);

export function inScope(host: string, s: Scope): boolean {
  if (!isHostname(host) || !isHostname(s.root)) return false;
  if (host !== s.root && !(s.subdomains && isWithin(host, s.root))) return false;
  return !s.exclude.some((x) => isWithin(host, x));
}

/** Turns what a person typed into a canonical hostname, or null. */
export function normalizeHostname(input: string): string | null {
  let s = input.trim();
  if (/^https?:\/\//i.test(s)) {
    try {
      s = new URL(s).hostname;
    } catch {
      return null;
    }
  }
  s = s.replace(/\.$/, "");
  // domainToASCII applies IDNA and lower-cases, but it also percent-decodes and
  // reinterprets odd input, so reject anything that is not plausibly a name.
  if (/[\s/\\@:?#%*[\]]/.test(s)) return null;
  const ascii = /^[\x21-\x7e]+$/.test(s) ? s.toLowerCase() : domainToASCII(s);
  return isHostname(ascii) ? ascii : null;
}

export type RootCheck = { ok: true; root: string } | { ok: false; reason: string };

/** Refuses roots nobody can own outright, such as co.uk or github.io. */
export function checkRootDomain(input: string): RootCheck {
  const root = normalizeHostname(input);
  if (!root) return { ok: false, reason: "Enter a domain name such as example.com." };
  const p = parse(root, { allowPrivateDomains: true });
  if (p.isIp) return { ok: false, reason: "IP addresses cannot be added. Enter a domain name." };
  if (!p.domain)
    return { ok: false, reason: `${root} is a public suffix shared by many owners, so it cannot be authorized.` };
  return { ok: true, root };
}
