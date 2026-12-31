// Passive DAST & hardened HTTP rules evaluated from bounded same-origin crawl
// results and response headers. Strictly non-destructive: no exploit payloads.
import type { Context, Rule, Verdict } from "./rules";
import { inconclusive, pass, unknown } from "./rules";
import type { HttpResult, Severity } from "./types";

const fail = (severity: Severity, title: string, evidence: [string, string][]): Verdict => ({
  state: "fail",
  draft: { severity, title, evidence: evidence.map(([label, value]) => ({ label, value })) },
});

const cwe = (n: number, label: string) => ({
  label: `CWE-${n}: ${label}`,
  url: `https://cwe.mitre.org/data/definitions/${n}.html`,
});

const noCrawl = (c: Context): Verdict | null => {
  if (c.result.dns.status === "nxdomain") return pass("The hostname no longer resolves.");
  if (c.result.tls.status === "refused" && c.result.http.status === "refused")
    return pass("No web service is listening.");
  return c.result.crawl ? null : unknown("The scan did not run application crawl checks.");
};

const primaryHttp = (c: Context): HttpResult | null => {
  if (c.result.https.status === "ok") return c.result.https;
  if (c.result.tls.status === "refused" && c.result.http.status === "ok") return c.result.http;
  return null;
};

export function dastRules(): Rule[] {
  return [
    {
      id: "dast.cors",
      category: "HTTP",
      name: "Permissive CORS policy",
      check: "CORS does not reflect arbitrary origins or pair wildcard with credentials",
      rationale:
        "Reflecting an arbitrary Origin header with Access-Control-Allow-Credentials: true allows any malicious website to read authenticated responses from a visitor's browser. Critical when credentials are allowed with a reflected origin, high otherwise.",
      fix: "Validate the Origin header against an explicit allowlist of trusted origins instead of reflecting it, and never combine wildcard origins with Access-Control-Allow-Credentials: true.",
      references: [cwe(942, "Permissive cross-domain policy with untrusted domains")],
      reproduce: (h) =>
        `curl -sSI -H "Origin: https://aegis-cors-check.invalid" https://${h}/ | grep -i access-control`,
      evaluate: (c) => {
        const nc = noCrawl(c);
        if (nc) return nc;
        const issues = c.result.crawl?.corsIssues ?? [];
        if (issues.length === 0) return pass("CORS does not reflect arbitrary origins.");
        const crit = issues.some((i) => i.reflected && i.allowCredentials);
        return fail(
          crit ? "critical" : "high",
          crit ? "CORS reflects arbitrary origins with credentials enabled" : "CORS policy trusts arbitrary origins",
          issues.map((i) => [
            i.page,
            `Allow-Origin: ${i.allowOrigin}${i.allowCredentials ? ", Allow-Credentials: true" : ""}`,
          ]),
        );
      },
    },
    {
      id: "dast.client_secrets",
      category: "Exposure",
      name: "Secret or API key leaked in client-side code",
      check: "No hardcoded credentials appear in public HTML or JavaScript",
      rationale:
        "API keys, tokens, or private keys embedded in public HTML or JavaScript bundles can be harvested immediately by any visitor. Critical; Aegis records only the key type and a redacted prefix.",
      fix: "Remove the secret from client-side code and move calls that require it to a backend service. Rotate the exposed key immediately.",
      references: [cwe(798, "Use of hard-coded credentials")],
      reproduce: (h) => `curl -sS https://${h}/ | head -c 4096`,
      evaluate: (c) => {
        const nc = noCrawl(c);
        if (nc) return nc;
        const leaks = c.result.crawl?.secretLeaks ?? [];
        if (leaks.length === 0) return pass("No hardcoded secrets detected in crawled HTML or JavaScript.");
        return fail(
          "critical",
          `${leaks.length} hardcoded ${leaks.length === 1 ? "secret" : "secrets"} detected in client-side code`,
          leaks.map((l) => [`${l.kind} (${l.page})`, `Redacted prefix: ${l.prefix}`]),
        );
      },
    },
    {
      id: "dast.forms",
      category: "HTTP",
      name: "Insecure HTML form configuration",
      check: "Forms protect credentials and state-changing submissions",
      rationale:
        "Password forms submitted over cleartext HTTP or to unexpected third-party origins expose credentials. POST forms without a CSRF token indicator may allow cross-site request forgery. High for cleartext/cross-origin password forms, medium for missing CSRF protection.",
      fix: "Serve and submit all forms over HTTPS to same-origin endpoints, and include anti-CSRF tokens (or SameSite=Strict/Lax cookies with Fetch metadata checks) on state-changing POST forms.",
      references: [cwe(352, "Cross-Site Request Forgery")],
      reproduce: (h) => `curl -sS https://${h}/ | grep -i "<form"`,
      evaluate: (c) => {
        const nc = noCrawl(c);
        if (nc) return nc;
        const forms = c.result.crawl?.forms ?? [];
        const badPw = forms.filter((f) => f.hasPassword && (f.cleartextAction || f.crossOriginAction));
        if (badPw.length > 0) {
          return fail(
            "high",
            "Password form submits over cleartext HTTP or to another origin",
            badPw.map((f) => [
              f.page,
              `${f.method} → ${f.action} (${[f.cleartextAction && "cleartext", f.crossOriginAction && "cross-origin"].filter(Boolean).join(", ")})`,
            ]),
          );
        }
        const noCsrf = forms.filter((f) => f.method === "POST" && !f.hasCsrfToken);
        if (noCsrf.length > 0) {
          return fail(
            "medium",
            `${noCsrf.length} POST ${noCsrf.length === 1 ? "form lacks" : "forms lack"} a CSRF token`,
            noCsrf.slice(0, 10).map((f) => [f.page, `POST → ${f.action}`]),
          );
        }
        return pass("No insecure forms detected across crawled pages.");
      },
    },
    {
      id: "dast.mixed_content",
      category: "HTTP",
      name: "Active mixed content on HTTPS page",
      check: "HTTPS pages do not load scripts, iframes, or stylesheets over HTTP",
      rationale:
        "Loading active resources over plain HTTP on an HTTPS page lets a network attacker inject arbitrary JavaScript into the encrypted origin. Medium.",
      fix: "Update all script, iframe, and stylesheet references to HTTPS and consider adding upgrade-insecure-requests to your Content-Security-Policy.",
      references: [cwe(319, "Cleartext transmission of sensitive information")],
      reproduce: (h) => `curl -sS https://${h}/ | grep -iE "<(script|iframe|link)[^>]+http://"`,
      evaluate: (c) => {
        const nc = noCrawl(c);
        if (nc) return nc;
        const mixed = c.result.crawl?.mixedContent ?? [];
        if (mixed.length === 0) return pass("No active mixed content found on crawled pages.");
        return fail(
          "medium",
          `Active mixed content loaded on ${mixed.length} ${mixed.length === 1 ? "reference" : "references"}`,
          mixed.slice(0, 10).map((m) => [m.page, m.url]),
        );
      },
    },
    {
      id: "dast.crawl_cookies",
      category: "HTTP",
      name: "Unprotected cookies set on application routes",
      check: "Cookies on crawled routes carry Secure and HttpOnly attributes",
      rationale:
        "Session or state cookies set on non-root application pages without Secure or HttpOnly are vulnerable to interception or script theft. Medium when Secure is missing, low when only HttpOnly is missing.",
      fix: "Apply Secure, HttpOnly, and SameSite attributes consistently across all routes and authentication endpoints.",
      references: [cwe(614, "Sensitive cookie in HTTPS session without Secure attribute")],
      reproduce: (h) => `curl -sSI https://${h}/ | grep -i set-cookie`,
      evaluate: (c) => {
        const nc = noCrawl(c);
        if (nc) return nc;
        const bad = c.result.crawl?.insecureCookies ?? [];
        if (bad.length === 0) return pass("No unprotected cookies found on crawled routes.");
        const missingSecure = bad.some((k) => k.missingSecure);
        return fail(
          missingSecure ? "medium" : "low",
          missingSecure ? "Crawled routes set cookies without Secure" : "Crawled routes set cookies without HttpOnly",
          bad
            .slice(0, 10)
            .map((k) => [
              `${k.name} (${k.page})`,
              `missing ${[k.missingSecure && "Secure", k.missingHttpOnly && "HttpOnly"].filter(Boolean).join(", ")}`,
            ]),
        );
      },
    },
    {
      id: "http.csp_weak",
      category: "HTTP",
      name: "Content Security Policy uses unsafe directives",
      check: "Enforced CSP avoids unsafe-inline, unsafe-eval, and wildcard script sources",
      rationale:
        "A CSP that allows 'unsafe-inline', 'unsafe-eval', or '*' in script-src/default-src provides weak protection against cross-site scripting. Low.",
      fix: "Replace 'unsafe-inline' and 'unsafe-eval' with cryptographic nonces or hashes, and avoid wildcard script sources.",
      references: [
        {
          label: "OWASP CSP cheat sheet",
          url: "https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html",
        },
      ],
      reproduce: (h) => `curl -sSI https://${h}/ | grep -i content-security-policy`,
      evaluate: (c) => {
        if (c.result.dns.status === "nxdomain") return pass("The hostname no longer resolves.");
        const h = primaryHttp(c);
        if (!h) {
          if (c.result.tls.status === "refused" && c.result.http.status === "refused")
            return pass("No web service is listening.");
          return unknown("No HTTP response was received.");
        }
        // A server error or a refusal says nothing about the normal headers,
        // and must never resolve a finding.
        const inc = inconclusive(h);
        if (inc) return inc;
        const csp = h.headers?.["content-security-policy"]?.join("; ") ?? "";
        if (!csp) return pass("Handled by the missing-CSP rule.");
        const directives = csp.split(";").map((d) => d.trim());
        const issues: [string, string][] = [];
        for (const d of directives) {
          const lower = d.toLowerCase();
          if (lower.startsWith("script-src") || lower.startsWith("default-src")) {
            if (lower.includes("'unsafe-inline'") && !lower.includes("'strict-dynamic'"))
              issues.push([d.split(/\s+/)[0] ?? "directive", "allows 'unsafe-inline'"]);
            if (lower.includes("'unsafe-eval'"))
              issues.push([d.split(/\s+/)[0] ?? "directive", "allows 'unsafe-eval'"]);
            if (/(^|\s)\*(\s|$)/.test(lower)) issues.push([d.split(/\s+/)[0] ?? "directive", "allows wildcard '*'"]);
          }
        }
        if (issues.length === 0) return pass("Enforced CSP has no unsafe script directives.");
        return fail("low", "Content Security Policy contains unsafe script directives", issues);
      },
    },
    {
      id: "http.security_headers",
      category: "HTTP",
      name: "Defense-in-depth browser headers missing",
      check: "Referrer-Policy, Permissions-Policy, and Cross-Origin-Opener-Policy are set",
      rationale:
        "Modern browser isolation headers limit referrer leakage, restrict powerful browser APIs, and isolate browsing contexts. Informational.",
      fix: "Add Referrer-Policy (e.g. strict-origin-when-cross-origin), Permissions-Policy, and Cross-Origin-Opener-Policy: same-origin on HTML responses.",
      references: [
        {
          label: "OWASP Secure Headers Project",
          url: "https://owasp.org/www-project-secure-headers/",
        },
      ],
      reproduce: (h) =>
        `curl -sSI https://${h}/ | grep -iE "referrer-policy|permissions-policy|cross-origin-opener-policy"`,
      evaluate: (c) => {
        if (c.result.dns.status === "nxdomain") return pass("The hostname no longer resolves.");
        const h = primaryHttp(c);
        if (!h) {
          if (c.result.tls.status === "refused" && c.result.http.status === "refused")
            return pass("No web service is listening.");
          return unknown("No HTTP response was received.");
        }
        // A server error or a refusal says nothing about the normal headers,
        // and must never resolve a finding.
        const inc = inconclusive(h);
        if (inc) return inc;
        const code = h.statusCode ?? 0;
        if (code >= 300) return pass(`The root path answers ${code} and renders no page.`);
        const type = h.headers?.["content-type"]?.[0] ?? "";
        if (type && !/html/i.test(type)) return pass(`The root path serves ${type}, not a page.`);
        const missing = (["referrer-policy", "permissions-policy", "cross-origin-opener-policy"] as const).filter(
          (k) => !h.headers?.[k]?.length,
        );
        if (missing.length === 0) return pass("All defense-in-depth browser headers are present.");
        return fail(
          "info",
          `Missing ${missing.length} defense-in-depth browser ${missing.length === 1 ? "header" : "headers"}`,
          missing.map((k) => [k, "absent"]),
        );
      },
    },
  ];
}
