import known from "./data/known-vulns.json";

export interface VulnSignature {
  id: string;
  product: string;
  range: { ge?: string; lt?: string };
  severity: "critical" | "high" | "medium" | "low";
  kev: boolean;
  title: string;
  note?: string;
}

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

const SLASH_PRODUCTS: Record<string, string> = {
  apache: "Apache",
  nginx: "nginx",
  "microsoft-iis": "Microsoft-IIS",
  php: "PHP",
  openssl: "OpenSSL",
  openssh: "OpenSSH",
  jetty: "Jetty",
  tomcat: "Tomcat",
  "apache-coyote": "Tomcat",
  envoy: "Envoy",
  haproxy: "HAProxy",
  caddy: "Caddy",
  express: "Express",
  "next.js": "Next.js",
  nextjs: "Next.js",
  wordpress: "WordPress",
  drupal: "Drupal",
  mysql: "MySQL",
  mariadb: "MariaDB",
  postgresql: "PostgreSQL",
  redis: "Redis",
  elasticsearch: "Elasticsearch",
  memcached: "Memcached",
  docker: "Docker",
  exim: "Exim",
  postfix: "Postfix",
  vsftpd: "vsftpd",
  proftpd: "ProFTPD",
  log4j: "Log4j",
};

/**
 * Reads product and version pairs out of HTTP headers, HTML generator tags, and
 * network service banners (SSH, SMTP, FTP, MySQL/MariaDB, Redis, Memcached, Docker, Elasticsearch).
 * Only a banner that states a version is usable; a bare product name is ignored.
 */
export function fingerprint(banner: string): { product: string; version: string }[] {
  const out: { product: string; version: string }[] = [];
  const seen = new Set<string>();
  const push = (product: string, version: string) => {
    const key = `${product}@${version}`;
    if (!seen.has(key)) {
      seen.add(key);
      out.push({ product, version });
    }
  };

  // MariaDB disguised inside a MySQL handshake: "MySQL/10.5.12-MariaDB"
  const maria = /(\d+\.\d+(?:\.\d+)*)-MariaDB/i.exec(banner);
  if (maria?.[1]) {
    push("MariaDB", maria[1]);
  }

  // Standard "Product/1.2.3" (including 1.0.1f, 8.9p1, Next.js/14.1.0)
  for (const m of banner.matchAll(/([A-Za-z][A-Za-z0-9.-]*)\/(\d+(?:\.\d+)+[a-z0-9]*)/g)) {
    const name = m[1];
    const version = m[2];
    const product = name ? SLASH_PRODUCTS[name.toLowerCase()] : undefined;
    if (product && version) {
      if (product === "MySQL" && maria) continue;
      push(product, version);
    }
  }

  // OpenSSH wire banner: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1"
  for (const m of banner.matchAll(/OpenSSH[_-](\d+\.\d+(?:p\d+)?)/gi)) {
    if (m[1]) push("OpenSSH", m[1]);
  }

  // Space-separated banners: "vsFTPd 2.3.4", "ProFTPD 1.3.5", "Exim 4.91", "WordPress 5.8.1", "Drupal 8.5.0"
  for (const m of banner.matchAll(
    /\b(vsFTPd|ProFTPD|Exim|Postfix|WordPress|Drupal|Tomcat|Apache Struts|Redis|PostgreSQL|MySQL|MariaDB)\s+(\d+(?:\.\d+)+[a-z0-9]*)/gi,
  )) {
    const rawName = m[1]?.toLowerCase() ?? "";
    const version = m[2];
    const product = rawName === "apache struts" ? "Apache Struts" : SLASH_PRODUCTS[rawName];
    if (product && version) push(product, version);
  }

  return out;
}

export const BUILTIN_SIGNATURES = known.signatures as VulnSignature[];

/**
 * Matches banners against the built-in vulnerability set plus any additional
 * runtime signatures (e.g. synced from an external CISA KEV / OSV feed).
 * Everything here is "based on the version banner", never confirmed.
 */
export function matchKnownVulns(banners: string[], extraSignatures: VulnSignature[] = []): VulnMatch[] {
  const sigs = extraSignatures.length ? [...BUILTIN_SIGNATURES, ...extraSignatures] : BUILTIN_SIGNATURES;
  const seen = new Set<string>();
  const out: VulnMatch[] = [];
  for (const banner of banners) {
    for (const { product, version } of fingerprint(banner)) {
      for (const s of sigs) {
        // Normalize synthetic split IDs like "CVE-2024-4577-82" back to canonical CVE ID.
        const cveId = s.id.replace(/-\d{2}$/, "");
        if (s.product === product && inRange(version, s.range) && !seen.has(cveId + version)) {
          seen.add(cveId + version);
          out.push({ id: cveId, product, version, severity: s.severity, kev: s.kev, title: s.title, note: s.note });
        }
      }
    }
  }
  return out;
}
