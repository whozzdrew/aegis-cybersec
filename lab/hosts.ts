import type { CertSpec } from "./certs";
import type { Zone } from "./dns";

export const ROOT = "aegis-lab.test";
const at = (label: string) => `${label}.${ROOT}`;

// Loopback by default, so the lab is reachable only from this machine. The
// demo containers override these with addresses on their own private network,
// because there the prober runs beside the lab rather than on it.
/** The web servers listen here. */
const WEB = process.env.LAB_WEB_IP || "127.0.0.1";
/** Loopback too, but nothing listens on it, so connections are genuinely refused. */
const CLOSED = process.env.LAB_CLOSED_IP || "127.0.0.25";
/** The host with open database ports. Separate, so only it reports them. */
export const CACHE_IP = process.env.LAB_CACHE_IP || "127.0.0.30";

export interface Site {
  cert: CertSpec;
  status: number;
  headers: Record<string, string | string[]>;
  title: string;
  /** Accept TLS 1.0 and 1.1 as well. */
  legacyTls?: boolean;
  /** Serve the same page on port 80 instead of redirecting to HTTPS. */
  cleartext?: boolean;
  files?: Record<string, string>;
}

const HSTS = { "strict-transport-security": "max-age=31536000; includeSubDomains" };
const HARDENED = {
  ...HSTS,
  "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
  "x-frame-options": "DENY",
  "x-content-type-options": "nosniff",
  server: "nginx",
};
const HTML = { "content-type": "text/html; charset=utf-8" };

export const sites = (): Map<string, Site> =>
  new Map<string, Site>([
    [
      ROOT,
      {
        cert: { names: [ROOT, at("www")], expiresInDays: 80 },
        status: 200,
        title: "Aegis Lab",
        headers: { ...HTML, ...HARDENED },
        files: {
          "/.well-known/security.txt": `Contact: mailto:security@${ROOT}\nExpires: ${new Date(Date.now() + 180 * 86_400_000).toISOString()}\n`,
        },
      },
    ],
    [
      at("www"),
      {
        cert: { names: [ROOT, at("www")], expiresInDays: 80 },
        status: 301,
        title: "",
        headers: { ...HARDENED, location: `https://${ROOT}/` },
      },
    ],
    // A certificate whose renewal has stalled.
    [
      at("api"),
      {
        cert: { names: [at("api")], expiresInDays: 10.5 },
        status: 200,
        title: "",
        headers: { ...HARDENED, "content-type": "application/json" },
      },
    ],
    [
      at("shop"),
      {
        cert: { names: [at("shop")], expiresInDays: 70 },
        status: 200,
        title: "Lab Shop",
        cleartext: true,
        headers: {
          ...HTML,
          ...HSTS,
          "x-frame-options": "SAMEORIGIN",
          "x-content-type-options": "nosniff",
          server: "nginx",
          "set-cookie": ["cart=9f2c1e; Path=/", "session=5d41402a; Path=/; Secure; HttpOnly; SameSite=Lax"],
        },
      },
    ],
    [
      at("staging"),
      {
        cert: { names: [at("staging")], expiresInDays: 60 },
        status: 200,
        title: "Index of /",
        headers: { ...HTML, server: "nginx" },
      },
    ],
    [
      at("legacy"),
      {
        cert: { names: [at("legacy")], expiresInDays: -34.5 },
        status: 200,
        title: "Customer Extranet",
        legacyTls: true,
        headers: { ...HTML, server: "nginx/1.14.0" },
      },
    ],
    // Found only through certificate transparency: the name is not a common label.
    [
      at("orders-eu"),
      {
        cert: { names: [at("orders-eu")], expiresInDays: 75 },
        status: 401,
        title: "",
        headers: {
          ...HSTS,
          "www-authenticate": 'Basic realm="Orders"',
          "x-powered-by": "PHP/8.1.2",
          "content-type": "text/plain",
        },
      },
    ],
    [
      at("vpn"),
      {
        cert: { names: [at("vpn")], expiresInDays: 300, selfSigned: true },
        status: 200,
        title: "Remote access",
        headers: { ...HTML, ...HARDENED },
      },
    ],
  ]);

export const zone = (): Zone => {
  const z: Record<string, Record<string, unknown[]>> = {
    [ROOT]: {
      A: [WEB],
      NS: [at("ns1")],
      MX: [{ preference: 10, exchange: at("mail") }],
      TXT: ["v=spf1 mx -all"],
    },
    [`_dmarc.${ROOT}`]: { TXT: [`v=DMARC1; p=none; rua=mailto:dmarc@${ROOT}`] },
    [at("www")]: { CNAME: [ROOT] },
    [at("api")]: { A: [WEB] },
    [at("shop")]: { A: [WEB] },
    [at("staging")]: { A: [WEB] },
    [at("legacy")]: { A: [WEB] },
    [at("orders-eu")]: { A: [WEB] },
    [at("vpn")]: { A: [WEB] },
    [at("old-blog")]: { CNAME: ["aegis-lab-blog.hosting.test"] },
    [at("internal")]: { A: ["10.0.0.5"] },
    [at("mail")]: { A: [CLOSED] },
    [at("ns1")]: { A: [CLOSED] },
  };
  return new Map(Object.entries(z).map(([n, r]) => [n, new Map(Object.entries(r))]));
};

// --- Deliberately vulnerable hosts -----------------------------------------
// NOT part of the default lab: added only when a test (or operator) arms them via
// the control API (POST /vuln {on:true}), so the passive suite's expectations are
// untouched. Each is a genuine server returning a real, prober-detectable response
// — nothing is faked in Aegis's database. The .env carries realistic KEY=VALUE
// lines whose VALUES are obvious lab fakes; the prober only ever extracts the KEY
// NAMES (left of '='), never the value, so no secret value can reach Aegis.

/** A distinctive fake secret VALUE. Tests assert it NEVER appears in stored data. */
export const LAB_ENV_SECRET = "wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLE-LAB-DO-NOT-LEAK";
/** A second fake value, used the same way. */
export const LAB_DB_PASSWORD = "sup3rs3cr3t-lab-db-pw-DO-NOT-LEAK";

const ENV_FILE = `APP_ENV=production
APP_DEBUG=false
DB_HOST=db.internal.${ROOT}
DB_PASSWORD=${LAB_DB_PASSWORD}
AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
AWS_SECRET_ACCESS_KEY=${LAB_ENV_SECRET}
STRIPE_SECRET_KEY=NOT-A-REAL-KEY-lab-fixture-only-do-not-leak
JWT_SECRET=lab-jwt-signing-key-fake-value
`;

const GIT_CONFIG = `[core]
\trepositoryformatversion = 0
\tbare = false
[remote "origin"]
\turl = https://github.com/aegis-lab/exposed-app.git
\tfetch = +refs/heads/*:refs/remotes/origin/*
`;

const ACTUATOR_ENV = JSON.stringify({
  activeProfiles: ["production"],
  propertySources: [
    { name: "systemProperties", properties: {} },
    { name: "systemEnvironment", properties: {} },
    { name: "applicationConfig: [classpath:/application.yml]", properties: {} },
  ],
});

const PHPINFO =
  "<!doctype html><html><head><title>phpinfo()</title></head><body><h1>PHP Version 8.1.2</h1><table><tr><td>System</td><td>Linux</td></tr><tr><td>Loaded Configuration File</td><td>/etc/php/8.1/php.ini</td></tr></table><!-- phpinfo() --></body></html>";

const SERVER_STATUS = `<!doctype html><html><head><title>Apache Status</title></head><body><h1>Apache Server Status for ${at(
  "status",
)}</h1><dl><dt>Server uptime: 3 days</dt><dt>Total accesses: 12345</dt></dl><table><tr><th>Client</th><th>VHost</th><th>Request</th></tr></table></body></html>`;

// A genuine (minimal) ZIP local-file-header magic, so the prober sees a real archive.
const BACKUP_ZIP = "PK\x03\x04\x14\x00\x00\x00\x08\x00aegis-lab-backup-archive-bytes-follow-here";

// Exactly what a dangling CNAME to an unclaimed S3 bucket serves.
const S3_NOSUCHBUCKET = `<?xml version="1.0" encoding="UTF-8"?>
<Error><Code>NoSuchBucket</Code><Message>The specified bucket does not exist</Message><BucketName>aegis-lab-takeover</BucketName></Error>`;

/** The S3-style host a dangling CNAME points at (out of scope; never scanned directly). */
const TAKEOVER_TARGET = "aegis-lab-takeover.s3.amazonaws.com";

export const vulnSites = (): Map<string, Site> =>
  new Map<string, Site>([
    [
      at("env-leak"),
      {
        cert: { names: [at("env-leak")], expiresInDays: 65 },
        status: 200,
        title: "Checkout API",
        headers: { ...HTML, server: "nginx" },
        files: { "/.env": ENV_FILE },
      },
    ],
    [
      at("repo"),
      {
        cert: { names: [at("repo")], expiresInDays: 65 },
        status: 200,
        title: "Marketing Site",
        headers: { ...HTML, server: "Apache" },
        files: { "/.git/HEAD": "ref: refs/heads/main\n", "/.git/config": GIT_CONFIG },
      },
    ],
    [
      at("actuator"),
      {
        cert: { names: [at("actuator")], expiresInDays: 65 },
        status: 200,
        title: "Orders Service",
        headers: { ...HTML, server: "nginx" },
        files: { "/actuator/env": ACTUATOR_ENV },
      },
    ],
    [
      at("phpinfo"),
      {
        cert: { names: [at("phpinfo")], expiresInDays: 65 },
        status: 200,
        title: "Legacy Portal",
        headers: { ...HTML, "x-powered-by": "PHP/8.1.2", server: "Apache" },
        files: { "/phpinfo.php": PHPINFO },
      },
    ],
    [
      at("backups"),
      {
        cert: { names: [at("backups")], expiresInDays: 65 },
        status: 200,
        title: "Internal Tools",
        headers: { ...HTML, server: "nginx" },
        files: { "/backup.zip": BACKUP_ZIP },
      },
    ],
    [
      at("status"),
      {
        cert: { names: [at("status")], expiresInDays: 65 },
        status: 200,
        title: "Gateway",
        headers: { ...HTML, server: "Apache/2.4.41 (Ubuntu)" },
        files: { "/server-status": SERVER_STATUS },
      },
    ],
    // Server banner names a version with a known, actively-exploited (KEV) CVE.
    [
      at("outdated"),
      {
        cert: { names: [at("outdated")], expiresInDays: 65 },
        status: 200,
        title: "File Server",
        headers: { ...HTML, server: "Apache/2.4.49 (Unix)" },
      },
    ],
    // Dangling CNAME to an unclaimed S3 bucket: serves the provider's NoSuchBucket
    // page under our hostname, so the subdomain can be taken over.
    [
      at("takeover"),
      {
        cert: { names: [at("takeover")], expiresInDays: 65 },
        status: 200,
        title: "",
        headers: { "content-type": "application/xml" },
        files: { "/": S3_NOSUCHBUCKET },
      },
    ],
  ]);

export const vulnZone = (): Zone => {
  const z: Record<string, Record<string, unknown[]>> = {
    [at("env-leak")]: { A: [WEB] },
    [at("repo")]: { A: [WEB] },
    [at("actuator")]: { A: [WEB] },
    [at("phpinfo")]: { A: [WEB] },
    [at("backups")]: { A: [WEB] },
    [at("status")]: { A: [WEB] },
    [at("outdated")]: { A: [WEB] },
    [at("cache")]: { A: [CACHE_IP] },
    [at("takeover")]: { CNAME: [TAKEOVER_TARGET] },
    // The CNAME target resolves (so this is a takeover, not a plain dangling CNAME)
    // but is out of scope, so Aegis never probes it directly.
    [TAKEOVER_TARGET]: { A: [WEB] },
  };
  return new Map(Object.entries(z).map(([n, r]) => [n, new Map(Object.entries(r))]));
};

/** The vulnerable hosts as they would appear in certificate transparency. */
export const vulnLoggedNames = () =>
  ["env-leak", "repo", "actuator", "phpinfo", "backups", "status", "outdated", "takeover", "cache"].map(at);

/** crt.sh rows. Includes a retired name and one outside the domain, neither of which may become an asset. */
export const loggedNames = () => [
  `${ROOT}\n${at("www")}`,
  at("api"),
  at("shop"),
  at("staging"),
  at("legacy"),
  at("orders-eu"),
  at("old-blog"),
  at("retired-2019"),
  `login.not${ROOT}`,
  `*.${ROOT}`,
];
