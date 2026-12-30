import type { CertSpec } from "./certs";
import type { Zone } from "./dns";

export const ROOT = "aegis-lab.test";
const at = (label: string) => `${label}.${ROOT}`;

/** The web servers listen here. */
const WEB = "127.0.0.1";
/** Loopback too, but nothing listens on it, so connections are genuinely refused. */
const CLOSED = "127.0.0.25";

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
