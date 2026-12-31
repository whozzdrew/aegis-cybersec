import known from "./data/known-vulns.json";

export interface VulnMatch {
  id: string;
  product: string;
  version: string;
  severity: "critical" | "high" | "medium" | "low";
  kev: boolean;
  title: string;
  note?: string;
}

/** Compares dotted numeric versions. Non-numeric suffixes (1.2.3p1) compare after the number. */
export function compareVersions(a: string, b: string): number {
  const parts = (v: string) =>
    v.split(/[.-]/).map((p) => {
      const m = /^(\d+)(.*)$/.exec(p);
      return [m ? Number.parseInt(m[1] as string, 10) : 0, m ? (m[2] ?? "") : p] as const;
    });
  const [pa, pb] = [parts(a), parts(b)];
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const [na, sa] = pa[i] ?? [0, ""];
    const [nb, sb] = pb[i] ?? [0, ""];
    if (na !== nb) return na < nb ? -1 : 1;
    if (sa !== sb) {
      const cmp = sa.localeCompare(sb, undefined, { numeric: true, sensitivity: "base" });
      if (cmp !== 0) return cmp < 0 ? -1 : 1;
    }
  }
  return 0;
}

const inRange = (v: string, r: { ge?: string; lt?: string }) =>
  (r.ge === undefined || compareVersions(v, r.ge) >= 0) && (r.lt === undefined || compareVersions(v, r.lt) < 0);

/**
 * Reads a product and version out of a Server or X-Powered-By banner.
 * Only a banner that states a version is usable; a bare product name is not,
 * because matching a whole product to a CVE without a version is pure guesswork.
 */
export function fingerprint(banner: string): { product: string; version: string }[] {
  const out: { product: string; version: string }[] = [];
  // "Apache/2.4.49 (Unix)", "nginx/1.18.0", "Microsoft-IIS/10.0", "PHP/7.4.3"
  const map: Record<string, string> = {
    apache: "Apache",
    nginx: "nginx",
    "microsoft-iis": "Microsoft-IIS",
    php: "PHP",
    openssh: "OpenSSH",
    jetty: "Jetty",
  };
  for (const m of banner.matchAll(/([A-Za-z][A-Za-z-]+)\/(\d+(?:\.\d+)+)/g)) {
    const name = m[1];
    const version = m[2];
    const product = name ? map[name.toLowerCase()] : undefined;
    if (product && version) out.push({ product, version });
  }
  return out;
}

const SIGNATURES = known.signatures as {
  id: string;
  product: string;
  range: { ge?: string; lt?: string };
  severity: VulnMatch["severity"];
  kev: boolean;
  title: string;
  note?: string;
}[];

/** Matches banners against the known-vulnerability set. Everything here is "based on the version banner", never confirmed. */
export function matchKnownVulns(banners: string[]): VulnMatch[] {
  const seen = new Set<string>();
  const out: VulnMatch[] = [];
  for (const banner of banners) {
    for (const { product, version } of fingerprint(banner)) {
      for (const s of SIGNATURES) {
        if (s.product === product && inRange(version, s.range) && !seen.has(s.id + version)) {
          seen.add(s.id + version);
          out.push({ id: s.id, product, version, severity: s.severity, kev: s.kev, title: s.title, note: s.note });
        }
      }
    }
  }
  return out;
}
