import takeovers from "./data/takeovers.json";

export interface Takeover {
  service: string;
  severity: "critical" | "high" | "medium" | "low";
  via: string;
}

const SERVICES = takeovers.services as {
  service: string;
  cnameSuffixes: string[];
  fingerprints: string[];
  severity: Takeover["severity"];
}[];

/**
 * Detects a claimable subdomain takeover from read-only evidence: the CNAME
 * chain, the page title and a bounded root-body snippet. A match means the
 * provider currently serves its "unclaimed" page. Aegis never claims anything.
 */
export function matchTakeover(cnameChain: string[], title: string, snippet: string): Takeover | null {
  const hay = `${title}\n${snippet}`;
  for (const s of SERVICES) {
    const via = cnameChain.find((c) => s.cnameSuffixes.some((suf) => c === suf || c.endsWith(`.${suf}`)));
    if (via && s.fingerprints.some((f) => hay.includes(f))) return { service: s.service, severity: s.severity, via };
  }
  return null;
}
