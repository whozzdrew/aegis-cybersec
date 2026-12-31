import { getDomain } from "tldts";
import { activeRules } from "./active";
import { dastRules } from "./dast";
import { portRules } from "./ports";
import type { HttpResult, ProbeResult, Severity } from "./types";

export interface Evidence {
  label: string;
  value: string;
}

export interface Draft {
  severity: Severity;
  title: string;
  evidence: Evidence[];
}

/**
 * fail    - the condition was observed
 * pass    - it was checked and is absent, or no longer applies
 * unknown - it could not be checked; existing findings are left exactly as they are
 */
export type Verdict =
  { state: "fail"; draft: Draft } | { state: "pass"; why: string } | { state: "unknown"; why: string };

export interface Context {
  result: ProbeResult;
  isRoot: boolean;
  /** Whether the authorization covers subdomains, which mail policy records live on. */
  subdomains: boolean;
  now: Date;
}

export interface Rule {
  id: string;
  category: "TLS" | "HTTP" | "DNS" | "Email" | "Exposure" | "Software";
  /** The problem, as the title of a finding would put it. */
  name: string;
  /** The desired state, so that "passed" and "failed" read correctly beside it. */
  check: string;
  /** Why it matters and why it has the severity it has. */
  rationale: string;
  fix: string;
  references: { label: string; url: string }[];
  /** A command that lets the reader confirm the finding without Aegis. */
  reproduce: (host: string) => string;
  /** Rules that do not apply are left out entirely: they neither pass nor fail. */
  applies?: (c: Context) => boolean;
  evaluate: (c: Context) => Verdict;
}

export const pass = (why: string): Verdict => ({ state: "pass", why });
export const unknown = (why: string): Verdict => ({ state: "unknown", why });
const fail = (severity: Severity, title: string, evidence: [string, string][]): Verdict => ({
  state: "fail",
  draft: { severity, title, evidence: evidence.map(([label, value]) => ({ label, value })) },
});

const DAY = 86_400_000;

/**
 * Answers that say nothing about the site's configuration: server errors, and
 * refusals that usually come from a rate limiter or firewall reacting to us.
 */
const REFUSED = new Set([401, 403, 407, 408, 425, 429, 451]);
export const inconclusive = (h: HttpResult) => {
  const code = h.statusCode ?? 0;
  return code >= 500 || REFUSED.has(code)
    ? unknown(`The server answered ${code}, which says nothing about its normal configuration.`)
    : null;
};
const curl = (h: string) => `curl -sSI https://${h}/`;
const sclient = (h: string) => `openssl s_client -connect ${h}:443 -servername ${h} </dev/null`;
const mdn = (label: string, slug: string) => ({
  label: `MDN: ${label}`,
  url: `https://developer.mozilla.org/docs/Web/HTTP/Reference/Headers/${slug}`,
});
const rfc = (n: number, label: string) => ({
  label: `RFC ${n}: ${label}`,
  url: `https://www.rfc-editor.org/rfc/rfc${n}`,
});

const gone = (c: Context) => (c.result.dns.status === "nxdomain" ? pass("The hostname no longer resolves.") : null);

/** Runs a check that needs a certificate. */
function cert(c: Context, f: (x: NonNullable<ProbeResult["tls"]["certificate"]>) => Verdict): Verdict {
  const { tls } = c.result;
  if (tls.status === "refused") return pass("Port 443 is closed.");
  return (
    gone(c) ?? (tls.status === "ok" && tls.certificate ? f(tls.certificate) : unknown("No TLS handshake completed."))
  );
}

/** The response whose headers matter: HTTPS when served, otherwise plain HTTP. */
function response(c: Context): HttpResult | Verdict {
  const g = gone(c);
  if (g) return g;
  const { https, http, tls } = c.result;
  if (https.status === "ok") return https;
  if (tls.status === "refused" && http.status === "ok") return http;
  if (tls.status === "refused" && http.status === "refused") return pass("No web service is listening.");
  return unknown("No HTTP response was received.");
}

/** Browser-policy headers only mean something on a page that is actually rendered. */
function page(c: Context, f: (h: HttpResult) => Verdict): Verdict {
  const r = response(c);
  if ("state" in r) return r;
  const refused = inconclusive(r);
  if (refused) return refused;
  const code = r.statusCode ?? 0;
  if (code >= 300) return pass(`The root path answers ${code} and renders no page.`);
  const type = r.headers?.["content-type"]?.[0] ?? "";
  if (type && !/html/i.test(type)) return pass(`The root path serves ${type}, not a page.`);
  return f(r);
}

const addressLookupFailed = (c: Context) => c.result.dns.failedTypes.some((t) => t === "A" || t === "AAAA");

const header = (h: HttpResult, k: string) => h.headers?.[k]?.join(", ") ?? "";
const statusLine = (h: HttpResult): [string, string] => ["Response", `${h.scheme.toUpperCase()} ${h.statusCode}`];

/** A wildcard or a bare scheme lets any site frame the page. */
function ancestors(h: HttpResult): "restricted" | "absent" | "allows any site" {
  const found = [...header(h, "content-security-policy").matchAll(/frame-ancestors([^;,]*)/gi)];
  if (found.length === 0) return "absent";
  return found.every((m) => /(^|\s)(\*|https?:)(\s|$)/i.test(m[1] ?? "")) ? "allows any site" : "restricted";
}

const txt = (c: Context) =>
  c.result.dns.status !== "ok" || c.result.dns.failedTypes.includes("TXT") ? null : (c.result.dns.records.TXT ?? []);
const spf = (records: string[]) => records.filter((r) => /^v=spf1(\s|$)/i.test(r));

/**
 * CAA, SPF and DMARC are judged at the registrable domain only. A name such as
 * app.example.com inherits CAA and DMARC from a parent we may not be allowed to query.
 */
const isRegistrable = (c: Context) =>
  c.isRoot && c.subdomains && getDomain(c.result.hostname, { allowPrivateDomains: true }) === c.result.hostname;

export const RULES: Rule[] = [
  {
    id: "tls.expiry",
    category: "TLS",
    name: "Certificate expired or close to expiry",
    check: "Certificate is valid for more than 30 days",
    rationale:
      "Browsers and API clients refuse an expired certificate, so this becomes an outage at a known time. Severity rises as the date approaches: low at 30 days, medium at 14, high at 7 and after expiry.",
    fix: "Renew the certificate and confirm the new one is being served. If renewal is automated, check why it has not run.",
    references: [rfc(5280, "X.509 validity")],
    reproduce: (h) => `${sclient(h)} | openssl x509 -noout -enddate`,
    evaluate: (c) =>
      cert(c, (x) => {
        const left = (Date.parse(x.notAfter) - c.now.getTime()) / DAY;
        const days = Math.floor(Math.abs(left));
        const ev: [string, string][] = [
          ["Not after", x.notAfter],
          ["Issuer", x.issuer],
          ["Fingerprint (SHA-256)", x.fingerprint],
        ];
        const n = `${days} ${days === 1 ? "day" : "days"}`;
        if (left <= 0)
          return fail("high", days === 0 ? "Certificate expired today" : `Certificate expired ${n} ago`, ev);
        if (left > 30) return pass(`Valid for ${n}.`);
        const when = days === 0 ? "within a day" : `in ${n}`;
        return fail(left <= 7 ? "high" : left <= 14 ? "medium" : "low", `Certificate expires ${when}`, ev);
      }),
  },
  {
    id: "tls.hostname",
    category: "TLS",
    name: "Certificate does not match the hostname",
    check: "Certificate matches the hostname",
    rationale:
      "Clients cannot tell this server from an impostor, and users who click through the warning learn to ignore it. High because every visitor is affected.",
    fix: "Issue a certificate that lists this hostname as a subject alternative name, or stop serving the host.",
    references: [rfc(9525, "Service identity in TLS")],
    reproduce: (h) => `${sclient(h)} | openssl x509 -noout -ext subjectAltName`,
    evaluate: (c) =>
      cert(c, (x) =>
        x.hostnameOk
          ? pass("The certificate covers this hostname.")
          : fail("high", "Certificate is not valid for this hostname", [
              ["Requested name", c.result.hostname],
              ["Names on certificate", x.names.join(", ") || "none"],
              ["Fingerprint (SHA-256)", x.fingerprint],
            ]),
      ),
  },
  {
    id: "tls.untrusted",
    category: "TLS",
    name: "Certificate chain is not trusted",
    check: "Certificate chain is trusted",
    rationale:
      "The chain does not lead to a public root, so clients see a warning or fail. Common causes are a self-signed certificate or a missing intermediate. High because it breaks authentication of the server.",
    fix: "Use a certificate from a public authority and serve the full chain, including intermediates.",
    references: [rfc(5280, "Certification path validation")],
    reproduce: (h) => `${sclient(h)} 2>&1 | grep -i "verify"`,
    evaluate: (c) =>
      cert(c, (x) =>
        x.trusted
          ? pass("The chain validates against the system trust store.")
          : fail("high", x.selfSigned ? "Certificate is self-signed" : "Certificate chain is not trusted", [
              ["Problem", x.trustProblem ?? "unknown"],
              ["Issuer", x.issuer],
              ["Fingerprint (SHA-256)", x.fingerprint],
            ]),
      ),
  },
  {
    id: "tls.legacy",
    category: "TLS",
    name: "Accepts TLS 1.0 or 1.1",
    check: "TLS 1.0 and 1.1 are rejected",
    rationale:
      "Both versions were formally deprecated in 2021 and depend on SHA-1 and MD5. Medium because exploiting them needs a network position and an old client, but compliance baselines commonly forbid them.",
    fix: "Set the minimum protocol to TLS 1.2 on the server or load balancer.",
    references: [rfc(8996, "Deprecating TLS 1.0 and 1.1")],
    reproduce: (h) => `openssl s_client -connect ${h}:443 -servername ${h} -tls1_1 -cipher 'ALL@SECLEVEL=0' </dev/null`,
    evaluate: (c) => {
      const { tls } = c.result;
      if (tls.status === "refused") return pass("Port 443 is closed.");
      const g = gone(c);
      if (g) return g;
      if (tls.status !== "ok" || !tls.legacy || tls.legacy === "unknown")
        return unknown("The legacy handshake was inconclusive.");
      if (tls.legacy === "rejected") return pass("Handshakes below TLS 1.2 are rejected.");
      return fail("medium", `Server accepts ${tls.legacy}`, [
        ["Legacy handshake", `${tls.legacy} accepted`],
        ["Preferred version", tls.version ?? "unknown"],
      ]);
    },
  },
  {
    id: "tls.weak_key",
    category: "TLS",
    name: "Weak certificate key or signature",
    check: "Certificate key and signature are strong",
    rationale:
      "RSA keys under 2048 bits and SHA-1 signatures are below the baseline public authorities must meet. Medium because practical attacks remain expensive.",
    fix: "Reissue with an RSA key of at least 2048 bits or an ECDSA P-256 key, signed with SHA-256.",
    references: [
      {
        label: "CA/Browser Forum baseline requirements",
        url: "https://cabforum.org/working-groups/server/baseline-requirements/",
      },
    ],
    reproduce: (h) => `${sclient(h)} | openssl x509 -noout -text | grep -E "Public-Key|Signature Algorithm"`,
    evaluate: (c) =>
      cert(c, (x) => {
        const weakKey = (x.key === "RSA" && x.keyBits < 2048) || (x.key === "ECDSA" && x.keyBits < 256);
        const weakSig = /SHA1|MD5/i.test(x.signature) && !x.selfSigned;
        return weakKey || weakSig
          ? fail(
              "medium",
              weakKey
                ? `Certificate uses a ${x.keyBits}-bit ${x.key} key`
                : `Certificate is signed with ${x.signature}`,
              [
                ["Key", `${x.key} ${x.keyBits}-bit`],
                ["Signature", x.signature],
              ],
            )
          : pass("Key and signature meet the baseline.");
      }),
  },
  {
    id: "http.cleartext",
    category: "HTTP",
    name: "Content served without encryption",
    check: "Content is only served encrypted",
    rationale:
      "Anyone on the network path can read or alter the page. Medium when plain HTTP serves a page although HTTPS exists, high when HTTPS is not offered at all.",
    fix: "Answer every plain HTTP request with a permanent redirect to HTTPS.",
    references: [{ label: "CWE-319: Cleartext transmission", url: "https://cwe.mitre.org/data/definitions/319.html" }],
    reproduce: (h) => `curl -sSI http://${h}/`,
    evaluate: (c) => {
      const g = gone(c);
      if (g) return g;
      const { http, tls } = c.result;
      if (http.status === "refused") return pass("Port 80 is closed.");
      if (http.status !== "ok") return unknown("No answer on port 80.");
      const code = http.statusCode ?? 0;
      const refused = inconclusive(http);
      if (refused) return refused;
      if (code >= 400) return pass(`Port 80 answers ${code} and serves no content.`);
      if (code >= 300 && /^https:\/\//i.test(http.location ?? "")) return pass("Plain HTTP redirects to HTTPS.");
      const ev: [string, string][] = [
        ["Plain HTTP response", `${code}${http.location ? ` → ${http.location}` : ""}`],
        ["Port 443", tls.status === "ok" ? "open" : tls.status],
      ];
      if (tls.status === "refused") return fail("high", "Site is only available over plain HTTP", ev);
      return fail("medium", "Plain HTTP does not redirect to HTTPS", ev);
    },
  },
  {
    id: "http.hsts",
    category: "HTTP",
    name: "HSTS missing or too short",
    check: "HSTS is enabled",
    rationale:
      "Without HSTS a browser's first request can be made over HTTP and intercepted. Low because it needs an active attacker on the victim's network.",
    fix: "Send Strict-Transport-Security: max-age=31536000 on every HTTPS response. Add includeSubDomains once all subdomains support HTTPS.",
    references: [
      rfc(6797, "HTTP Strict Transport Security"),
      mdn("Strict-Transport-Security", "Strict-Transport-Security"),
    ],
    reproduce: (h) => `${curl(h)} | grep -i strict-transport-security`,
    evaluate: (c) => {
      const g = gone(c);
      if (g) return g;
      const { https, tls } = c.result;
      if (tls.status === "refused") return pass("Port 443 is closed.");
      if (https.status !== "ok") return unknown("No HTTPS response was received.");
      const v = header(https, "strict-transport-security");
      const age = Number(/max-age\s*=\s*"?(\d+)/i.exec(v)?.[1] ?? 0);
      if (age >= 15_552_000) return pass(`max-age is ${age} seconds.`);
      const refused = inconclusive(https);
      if (refused) return refused;
      return fail("low", v ? "HSTS lifetime is under six months" : "HSTS is not enabled", [
        statusLine(https),
        ["Strict-Transport-Security", v || "absent"],
      ]);
    },
  },
  {
    id: "http.csp",
    category: "HTTP",
    name: "No Content Security Policy",
    check: "A Content Security Policy is enforced",
    rationale:
      "A CSP limits the damage of an injection flaw. Its absence is not a vulnerability by itself, so this is low.",
    fix: "Start with Content-Security-Policy-Report-Only to see what would break, then enforce. A nonce-based script-src gives the most protection.",
    references: [
      mdn("Content-Security-Policy", "Content-Security-Policy"),
      {
        label: "OWASP CSP cheat sheet",
        url: "https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html",
      },
    ],
    reproduce: (h) => `${curl(h)} | grep -i content-security-policy`,
    evaluate: (c) =>
      page(c, (h) =>
        header(h, "content-security-policy")
          ? pass("A policy is enforced.")
          : fail("low", "No Content Security Policy", [
              statusLine(h),
              ["Content-Security-Policy", "absent"],
              ["Report-only policy", header(h, "content-security-policy-report-only") || "absent"],
            ]),
      ),
  },
  {
    id: "http.framing",
    category: "HTTP",
    name: "Page can be framed by any site",
    check: "Framing by other sites is restricted",
    rationale:
      "Another site can load this page invisibly and trick users into clicking it. Low, because it only matters where a click does something sensitive.",
    fix: "Send Content-Security-Policy: frame-ancestors 'self', or X-Frame-Options: DENY for older clients.",
    references: [{ label: "CWE-1021: Clickjacking", url: "https://cwe.mitre.org/data/definitions/1021.html" }],
    reproduce: (h) => `${curl(h)} | grep -iE "x-frame-options|frame-ancestors"`,
    evaluate: (c) =>
      page(c, (h) => {
        const fa = ancestors(h);
        return fa === "restricted" || (fa === "absent" && /deny|sameorigin/i.test(header(h, "x-frame-options")))
          ? pass("Framing is restricted.")
          : fail("low", "Page can be framed by any site", [
              statusLine(h),
              ["X-Frame-Options", header(h, "x-frame-options") || "absent"],
              ["CSP frame-ancestors", fa],
            ]);
      }),
  },
  {
    id: "http.nosniff",
    category: "HTTP",
    name: "Content type sniffing allowed",
    check: "Content type sniffing is off",
    rationale:
      "Browsers may interpret an uploaded file as script. Low: it matters mainly on hosts that serve user content.",
    fix: "Send X-Content-Type-Options: nosniff on every response.",
    references: [mdn("X-Content-Type-Options", "X-Content-Type-Options")],
    reproduce: (h) => `${curl(h)} | grep -i x-content-type-options`,
    evaluate: (c) =>
      page(c, (h) =>
        /nosniff/i.test(header(h, "x-content-type-options"))
          ? pass("nosniff is set.")
          : fail("low", "Content type sniffing is allowed", [
              statusLine(h),
              ["X-Content-Type-Options", header(h, "x-content-type-options") || "absent"],
            ]),
      ),
  },
  {
    id: "http.cookies",
    category: "HTTP",
    name: "Cookies without protective attributes",
    check: "Cookies carry protective attributes",
    rationale:
      "A cookie without Secure can travel over plain HTTP. Without HttpOnly it can be read by injected script. Medium when Secure is missing, low for HttpOnly alone, since some cookies are meant for script.",
    fix: "Set Secure, HttpOnly and SameSite on session cookies. Leave HttpOnly off only where page script needs the value.",
    references: [{ label: "CWE-614: Cookie without Secure", url: "https://cwe.mitre.org/data/definitions/614.html" }],
    reproduce: (h) => `${curl(h)} | grep -i set-cookie`,
    evaluate: (c) => {
      const h = response(c);
      if ("state" in h) return h;
      const refused = inconclusive(h);
      if (refused) return refused;
      const bad = (h.cookies ?? []).filter((k) => !k.secure || !k.httpOnly);
      if (bad.length === 0) return pass("No unprotected cookies on the root path.");
      const insecure = bad.some((k) => !k.secure);
      return fail(
        insecure ? "medium" : "low",
        insecure ? "Cookies set without Secure" : "Cookies readable by script",
        bad.map((k) => [
          k.name,
          `missing ${[!k.secure && "Secure", !k.httpOnly && "HttpOnly"].filter(Boolean).join(", ")}`,
        ]),
      );
    },
  },
  {
    id: "http.disclosure",
    category: "HTTP",
    name: "Software version disclosed",
    check: "Software versions are not disclosed",
    rationale:
      "A version number lets an attacker match the host against known flaws without probing. Informational: hiding it does not fix anything.",
    fix: "Remove version numbers from Server and X-Powered-By. Keeping the software patched matters more.",
    references: [{ label: "CWE-200: Information exposure", url: "https://cwe.mitre.org/data/definitions/200.html" }],
    reproduce: (h) => `${curl(h)} | grep -iE "^(server|x-powered-by|x-aspnet-version)"`,
    evaluate: (c) => {
      const h = response(c);
      if ("state" in h) return h;
      const hits = ["server", "x-powered-by", "x-aspnet-version"]
        .map((k): [string, string] => [k, header(h, k)])
        .filter(([, v]) => /\d+\.\d+/.test(v));
      const refused = inconclusive(h);
      if (refused && hits.length === 0) return refused;
      return hits.length
        ? fail("info", "Software version disclosed in headers", hits)
        : pass("No version numbers in headers.");
    },
  },
  {
    id: "http.listing",
    category: "Exposure",
    name: "Directory listing exposed",
    check: "No directory listing at the root path",
    rationale:
      "Visitors can browse files that were probably not meant to be listed. Medium because the contents are unknown to Aegis, which does not open them.",
    fix: "Turn off automatic indexes and review what was reachable.",
    references: [{ label: "CWE-548: Directory listing", url: "https://cwe.mitre.org/data/definitions/548.html" }],
    reproduce: (h) => `curl -sS https://${h}/ | grep -i "<title>"`,
    evaluate: (c) =>
      page(c, (h) =>
        /^(index of \/|directory listing (for|--))/i.test(h.title ?? "")
          ? fail("medium", "Directory listing exposed at the root path", [statusLine(h), ["Page title", h.title ?? ""]])
          : pass("The root path is not a directory listing."),
      ),
  },
  {
    id: "exposure.nonprod",
    category: "Exposure",
    name: "Non-production host open to the internet",
    check: "Not an open non-production host",
    rationale:
      "Test systems tend to have weaker credentials, debug output and copies of real data. Low because the judgement rests on the name alone: confirm whether this is intended.",
    fix: "Put the host behind a VPN, an identity-aware proxy or an address allowlist. If it is meant to be public, accept the finding with a note.",
    references: [
      { label: "CWE-668: Exposure to wrong sphere", url: "https://cwe.mitre.org/data/definitions/668.html" },
    ],
    reproduce: (h) => curl(h),
    evaluate: (c) => {
      const { hostname } = c.result;
      const domain = getDomain(hostname, { allowPrivateDomains: true }) ?? hostname; // never judge the .dev in example.dev
      const label = hostname
        .slice(0, -domain.length)
        .split(".")
        .find(
          (l) =>
            /^(dev|develop|staging|stage|stg|test|testing|qa|uat|sandbox|preprod|internal|jenkins|grafana|kibana|phpmyadmin)\d*$/.test(
              l,
            ) || /-(dev|staging|stg|test|qa|uat)$/.test(l),
        );
      if (!label) return pass("The name does not suggest a non-production system.");
      const h = response(c);
      if ("state" in h) return h;
      const code = h.statusCode ?? 0;
      const refused = code === 401 ? null : inconclusive(h);
      if (refused) return refused;
      if (code >= 300) return pass(`Unauthenticated requests get ${code}.`);
      return fail("low", "Non-production host open to the internet", [
        ["Matched label", label],
        statusLine(h),
        ["Page title", h.title || "none"],
      ]);
    },
  },
  {
    id: "dns.dangling",
    category: "DNS",
    name: "CNAME points to a name that does not exist",
    check: "CNAME target exists",
    rationale:
      "If the target can be registered by someone else, they can serve content from this hostname. High because takeover needs no access to your systems. Aegis does not check whether the target is claimable.",
    fix: "Remove the record, or recreate the resource it points to.",
    references: [
      {
        label: "OWASP: Subdomain takeover",
        url: "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/10-Test_for_Subdomain_Takeover",
      },
    ],
    reproduce: (h) => `dig ${h} A`,
    evaluate: (c) => {
      const { dns } = c.result;
      if (dns.status === "error") return unknown("The resolver did not answer.");
      if (dns.cnameChain.length === 0)
        return addressLookupFailed(c) ? unknown("One of the address lookups failed.") : pass("There is no CNAME.");
      return dns.status === "nxdomain"
        ? fail("high", "CNAME points to a name that does not exist", [
            ["Chain", [c.result.hostname, ...dns.cnameChain].join(" → ")],
            ["Resolver answer", "NXDOMAIN"],
          ])
        : pass("The CNAME target resolves.");
    },
  },
  {
    id: "dns.private_address",
    category: "DNS",
    name: "Public DNS reveals a private address",
    check: "No private addresses in public DNS",
    rationale:
      "It exposes internal numbering and can help DNS-rebinding attacks. Low. Aegis never connects to such an address.",
    fix: "Serve internal names from an internal zone.",
    references: [rfc(1918, "Private address space")],
    reproduce: (h) => `dig +short ${h} A`,
    evaluate: (c) => {
      const { dns } = c.result;
      if (dns.blockedAddresses.length === 0 && (dns.status === "error" || addressLookupFailed(c)))
        return unknown("The address lookup failed.");
      return dns.blockedAddresses.length
        ? fail("low", "Public DNS reveals a private address", [["Addresses", dns.blockedAddresses.join(", ")]])
        : pass("Only public addresses are published.");
    },
  },
  {
    id: "dns.caa",
    category: "DNS",
    name: "No CAA record",
    check: "CAA policy is published",
    rationale:
      "Any public authority may issue certificates for the domain. Informational: a CAA record narrows that, but authorities already validate control.",
    fix: 'Publish CAA records naming the authorities you use, for example 0 issue "letsencrypt.org".',
    references: [rfc(8659, "CAA")],
    reproduce: (h) => `dig +short ${h} CAA`,
    applies: isRegistrable,
    evaluate: (c) => {
      const g = gone(c);
      if (g) return g;
      const { dns } = c.result;
      if (dns.status !== "ok" || dns.failedTypes.includes("CAA")) return unknown("The CAA lookup failed.");
      return dns.records.CAA?.length
        ? pass("A CAA policy is published.")
        : fail("info", "No CAA record", [["CAA", "absent"]]);
    },
  },
  {
    id: "email.spf",
    category: "Email",
    name: "SPF missing or ineffective",
    check: "SPF restricts who can send mail",
    rationale:
      "Receivers cannot tell which servers may send mail for the domain. Medium when the domain handles mail or lets everyone send, low otherwise.",
    fix: 'Publish one SPF record that lists your senders and ends in ~all or -all. A domain that sends no mail should publish "v=spf1 -all".',
    references: [rfc(7208, "Sender Policy Framework")],
    reproduce: (h) => `dig +short ${h} TXT | grep -i spf1`,
    applies: isRegistrable,
    evaluate: (c) => {
      const g = gone(c);
      if (g) return g;
      const t = txt(c);
      if (!t || c.result.dns.failedTypes.includes("MX")) return unknown("The TXT or MX lookup failed.");
      const found = spf(t);
      const mail = (c.result.dns.records.MX?.length ?? 0) > 0;
      if (found.length === 0)
        return fail(mail ? "medium" : "low", "No SPF record", [
          ["SPF", "absent"],
          ["MX records", c.result.dns.records.MX?.join(", ") || "none"],
        ]);
      if (found.length > 1)
        return fail(
          "medium",
          "Multiple SPF records",
          found.map((r, i) => [`Record ${i + 1}`, r]),
        );
      const only = found[0] as string;
      if (/(^|\s)\+?all(\s|$)/i.test(only))
        return fail("medium", "SPF allows any server to send mail", [["SPF", only]]);
      if (!/(^|\s)([~-]all|redirect=\S+)(\s|$)/i.test(only))
        return fail("low", "SPF does not say what to do with other senders", [["SPF", only]]);
      return pass("One SPF record with a restrictive policy.");
    },
  },
  {
    id: "email.dmarc",
    category: "Email",
    name: "DMARC missing or not enforced",
    check: "DMARC is enforced",
    rationale:
      "Without an enforced DMARC policy, forged mail from your exact domain can still be delivered. Medium when absent, low when present with p=none.",
    fix: "Publish a DMARC record with p=none and a rua address, review the reports, then move to quarantine and reject.",
    references: [rfc(7489, "DMARC")],
    reproduce: (h) => `dig +short _dmarc.${h} TXT`,
    applies: isRegistrable,
    evaluate: (c) => {
      const g = gone(c);
      if (g) return g;
      const recs = c.result.dns.records.DMARC;
      if (!recs) return unknown("The DMARC lookup failed.");
      if (recs.length > 1)
        return fail(
          "medium",
          "Multiple DMARC records, so none applies",
          recs.map((x, i) => [`Record ${i + 1}`, x]),
        );
      const r = recs[0];
      if (!r) return fail("medium", "No DMARC record", [[`_dmarc.${c.result.hostname}`, "absent"]]);
      const p = /;\s*p\s*=\s*(\w+)/i.exec(r)?.[1]?.toLowerCase();
      if (p === "quarantine" || p === "reject") return pass(`Policy is ${p}.`);
      return fail("low", "DMARC policy is not enforced", [["DMARC", r]]);
    },
  },
  {
    id: "exposure.security_txt",
    category: "Exposure",
    name: "No security.txt",
    check: "security.txt is published",
    rationale: "Researchers who find a problem have no stated way to report it. Informational.",
    fix: "Serve /.well-known/security.txt with Contact and Expires fields.",
    references: [rfc(9116, "security.txt")],
    reproduce: (h) => `curl -sS https://${h}/.well-known/security.txt`,
    applies: (c) => c.isRoot,
    evaluate: (c) => {
      const g = gone(c);
      if (g) return g;
      const s = c.result.securityTxt;
      if (c.result.tls.status === "refused") return pass("Port 443 is closed.");
      if (!s || s.status === "unknown") return unknown("The file could not be fetched.");
      if (s.status === "absent") return fail("info", "No security.txt", [["/.well-known/security.txt", "absent"]]);
      if (s.expires && Date.parse(s.expires) < c.now.getTime())
        return fail("info", "security.txt has expired", [["Expires", s.expires]]);
      return pass("security.txt is published.");
    },
  },
];

RULES.push(...activeRules(), ...portRules(), ...dastRules());

export const RULE_BY_ID = new Map(RULES.map((r) => [r.id, r]));
export const evaluateAll = (c: Context) =>
  RULES.filter((r) => r.applies?.(c) ?? true).map((rule) => ({ rule, verdict: rule.evaluate(c) }));
