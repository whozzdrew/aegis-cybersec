// Active detectors. The prober fetches a fixed allowlist of well-known paths
// (spec/inspect-paths.json) with plain GETs and returns only bounded,
// secret-free signals. These rules interpret that evidence. Nothing here sends
// a payload or exploits anything: the "attacker's point of view" is in what we
// look for, not in what we do. A scan that did not run the active checks leaves
// every path-based rule "unknown", never "pass".
import { matchKnownVulns } from "./cve";
import type { Context, Rule, Verdict } from "./rules";
import { pass, unknown } from "./rules";
import { classifySecrets } from "./secrets";
import { matchTakeover } from "./takeover";
import type { PathResult, Severity } from "./types";

const find = (c: Context, id: string): PathResult | undefined => c.result.active?.paths.find((p) => p.id === id);
const noActive = (c: Context): Verdict | null =>
  c.result.active ? null : unknown("The scan did not run active exposure checks.");
const hit = (severity: Severity, title: string, evidence: [string, string][]): Verdict => ({
  state: "fail",
  draft: { severity, title, evidence: evidence.map(([label, value]) => ({ label, value })) },
});
const owasp = (slug: string, label: string) => ({
  label: `OWASP: ${label}`,
  url: `https://owasp.org/www-community/${slug}`,
});
const cwe = (n: number, label: string) => ({
  label: `CWE-${n}: ${label}`,
  url: `https://cwe.mitre.org/data/definitions/${n}.html`,
});

/**
 * A path check that did not complete cleanly (missing result, network error,
 * budget exhaustion, 429 or 5xx) proves nothing and must never close a finding.
 * 401/403/404/410 are conclusive negatives (blocking /.env with 403 is a fix).
 */
function inconclusivePath(p: PathResult | undefined, path: string): Verdict | null {
  if (!p) return null;
  if (p.outcome !== "ok") return unknown(`Could not check ${path} (${p.outcome}).`);
  if (p.status === 429 || p.status >= 500) return unknown(`${path} answered HTTP ${p.status}, which is inconclusive.`);
  return null;
}

/** A path whose mere presence (HTTP 200 plus a confirming signal) is the finding. */
function exposure(opts: {
  id: string;
  name: string;
  check: string;
  paths: [string, string][];
  signal: string;
  severity: Severity;
  title: string;
  rationale: string;
  fix: string;
  references: { label: string; url: string }[];
}): Rule {
  return {
    id: opts.id,
    category: "Exposure",
    name: opts.name,
    check: opts.check,
    rationale: opts.rationale,
    fix: opts.fix,
    references: opts.references,
    reproduce: (h) => `curl -sS -o /dev/null -w '%{http_code}' https://${h}${opts.paths[0]?.[1] ?? "/"}`,
    evaluate: (c) => {
      const na = noActive(c);
      if (na) return na;
      let inc: Verdict | null = null;
      for (const [id, path] of opts.paths) {
        const p = find(c, id);
        if (p && p.status === 200 && p.signals[opts.signal])
          return hit(opts.severity, opts.title, [
            ["Path", path],
            ["Reachable", `HTTP 200, ${String((p.signals.length as number) ?? "")} bytes`.trim().replace(/,\s*$/, "")],
          ]);
        inc ??= inconclusivePath(p, path);
      }
      if (inc) return inc;
      return pass(`None of ${opts.paths.map(([, p]) => p).join(", ")} is reachable.`);
    },
  };
}

export function activeRules(): Rule[] {
  return [
    {
      id: "active.env",
      category: "Exposure",
      name: "Environment file exposed",
      check: "No .env file is reachable",
      rationale:
        "A served .env usually holds live credentials — database passwords, API keys, signing secrets. Anyone can download it and use what is inside. Critical and, when present, the first thing to fix. Aegis records the key names it saw, never the values.",
      fix: "Remove the file from the web root and block dotfiles at the server. Then rotate every secret it contained, because you must assume they are compromised.",
      references: [cwe(538, "File and directory information exposure")],
      reproduce: (h) => `curl -s https://${h}/.env`,
      evaluate: (c) => {
        const na = noActive(c);
        if (na) return na;
        let inc: Verdict | null = null;
        for (const [id, path] of [
          ["env", "/.env"],
          ["env-prod", "/.env.production"],
        ] as const) {
          const p = find(c, id);
          if (p && p.status === 200 && p.signals.envLooksReal) {
            const keys = (p.signals.envKeyNames as string[]) ?? [];
            const money = classifySecrets(keys);
            const ev: [string, string][] = [
              ["Path", path],
              ["Secret keys exposed", keys.join(", ") || "present"],
              ["Variables", String(p.signals.envCount ?? keys.length)],
            ];
            // Surface direct financial blast radius first: these cost real money the moment they leak.
            if (money.length)
              ev.splice(1, 0, ["Costs you money immediately", money.map((m) => `${m.key} — ${m.risk}`).join("; ")]);
            return hit(
              "critical",
              money.length
                ? "Exposed environment file includes money-losing secrets"
                : "Environment file with secrets is publicly reachable",
              ev,
            );
          }
          inc ??= inconclusivePath(p, path);
        }
        if (inc) return inc;
        return pass("No .env file is reachable.");
      },
    },
    {
      id: "active.git",
      category: "Exposure",
      name: "Git repository exposed",
      check: "No .git directory is served",
      rationale:
        "A served .git directory lets anyone reconstruct your full source history, which often contains credentials and the shape of your systems. High, because it needs no skill to pull.",
      fix: "Stop serving the .git directory. Deploy build artifacts, not the working tree, and block .git at the server.",
      references: [cwe(527, "Exposure of version-control directory")],
      reproduce: (h) => `curl -s https://${h}/.git/HEAD`,
      evaluate: (c) => {
        const na = noActive(c);
        if (na) return na;
        const p = find(c, "git-head");
        if (p && p.status === 200 && p.signals.gitRef) {
          const remote = find(c, "git-config")?.signals.gitRemoteHost;
          return hit("high", "Git repository is downloadable", [
            ["Path", "/.git/HEAD"],
            ["Ref", String(p.signals.gitRef)],
            ...(remote ? [["Remote host", String(remote)] as [string, string]] : []),
          ]);
        }
        return inconclusivePath(p, "/.git/HEAD") ?? pass("No .git directory is served.");
      },
    },
    exposure({
      id: "active.backup",
      name: "Backup or database dump exposed",
      check: "No backup archive or SQL dump is reachable",
      paths: [
        ["backup-zip", "/backup.zip"],
        ["db-sql", "/database.sql"],
        ["dump-sql", "/dump.sql"],
      ],
      signal: "archive",
      severity: "high",
      title: "A backup or database dump is publicly reachable",
      rationale:
        "A dropped backup can contain the whole database or application source, including secrets. High, because downloading it needs nothing but the URL.",
      fix: "Remove the file and keep backups outside the web root. Rotate anything sensitive it held.",
      references: [cwe(530, "Exposure of backup file")],
    }),
    {
      id: "active.wp-config",
      category: "Exposure",
      name: "Source backup exposed",
      check: "No source-file backup is reachable",
      rationale:
        "An editor or deploy backup of a source file (for example wp-config.php.bak) is served as text instead of being executed, revealing credentials and logic. High.",
      fix: "Remove the backup file and block the backup extensions at the server.",
      references: [cwe(530, "Exposure of backup file")],
      reproduce: (h) => `curl -s https://${h}/wp-config.php.bak`,
      evaluate: (c) => {
        const na = noActive(c);
        if (na) return na;
        const p = find(c, "wp-config-bak");
        if (p && p.status === 200 && p.signals.phpSource)
          return hit("high", "A source-file backup is served as text", [["Path", "/wp-config.php.bak"]]);
        return inconclusivePath(p, "/wp-config.php.bak") ?? pass("No source-file backup is reachable.");
      },
    },
    exposure({
      id: "active.actuator",
      name: "Spring Boot actuator exposed",
      check: "No sensitive actuator endpoint is reachable",
      paths: [["actuator-env", "/actuator/env"]],
      signal: "actuator",
      severity: "high",
      title: "A sensitive actuator endpoint is reachable",
      rationale:
        "Open actuator endpoints such as /actuator/env disclose configuration and secrets and can sometimes be turned into code execution. High.",
      fix: "Expose only /actuator/health, and require authentication for the rest.",
      references: [owasp("attacks/", "Sensitive data exposure")],
    }),
    exposure({
      id: "active.phpinfo",
      name: "phpinfo() exposed",
      check: "No phpinfo() page is reachable",
      paths: [
        ["phpinfo", "/phpinfo.php"],
        ["phpinfo-alt", "/info.php"],
      ],
      signal: "phpinfo",
      severity: "medium",
      title: "A phpinfo() page is public",
      rationale:
        "phpinfo() lists the full PHP configuration, paths, modules and environment, which helps an attacker tailor the next step. Medium.",
      fix: "Delete the file. It should never be on a production host.",
      references: [cwe(200, "Information exposure")],
    }),
    exposure({
      id: "active.server-status",
      name: "Apache server-status exposed",
      check: "No server-status page is reachable",
      paths: [["server-status", "/server-status"]],
      signal: "serverStatus",
      severity: "medium",
      title: "Apache server-status is public",
      rationale:
        "mod_status shows live requests, client addresses and URLs, leaking traffic and internal paths. Medium.",
      fix: "Restrict /server-status to localhost or an allowlist.",
      references: [cwe(200, "Information exposure")],
    }),
    exposure({
      id: "active.api-doc",
      name: "API schema exposed",
      check: "No API schema is published unauthenticated",
      paths: [
        ["swagger", "/swagger.json"],
        ["openapi", "/openapi.json"],
      ],
      signal: "apiDoc",
      severity: "info",
      title: "An API schema is published without authentication",
      rationale:
        "An open OpenAPI or Swagger document maps every endpoint and parameter. Often intended, sometimes not. Informational: review whether this surface should be public.",
      fix: "If the API is not public, require authentication for the schema and the endpoints.",
      references: [cwe(200, "Information exposure")],
    }),
    exposure({
      id: "active.pprof",
      name: "Go debug profiling endpoint exposed",
      check: "No Go pprof debug endpoint is reachable",
      paths: [["pprof", "/debug/pprof/"]],
      signal: "goPprof",
      severity: "high",
      title: "Go debug/pprof profiling endpoint is publicly reachable",
      rationale:
        "Publicly accessible /debug/pprof/ exposes goroutine stack traces, memory profiles, command-line arguments, and can be abused to trigger CPU/memory exhaustion. High.",
      fix: "Bind Go's pprof/expvar handlers to localhost or an internal admin port rather than the default public HTTP mux.",
      references: [cwe(215, "Insertion of sensitive information into debugging code")],
    }),
    exposure({
      id: "active.expvar",
      name: "Go expvar debug variables exposed",
      check: "No /debug/vars endpoint is reachable",
      paths: [["expvar", "/debug/vars"]],
      signal: "goExpvar",
      severity: "medium",
      title: "Go /debug/vars endpoint is publicly reachable",
      rationale: "Go's expvar handler discloses process command-line arguments and runtime memory statistics. Medium.",
      fix: "Restrict /debug/vars to localhost or internal monitoring networks.",
      references: [cwe(215, "Insertion of sensitive information into debugging code")],
    }),
    exposure({
      id: "active.metrics",
      name: "Prometheus metrics endpoint exposed",
      check: "No Prometheus /metrics endpoint is publicly reachable",
      paths: [["metrics", "/metrics"]],
      signal: "prometheusMetrics",
      severity: "medium",
      title: "Prometheus /metrics endpoint is publicly reachable",
      rationale:
        "Unauthenticated /metrics endpoints leak internal service topology, software versions, route names, and operational telemetry. Medium.",
      fix: "Restrict /metrics to your monitoring network or require authentication.",
      references: [cwe(200, "Information exposure")],
    }),
    exposure({
      id: "active.docker-compose",
      name: "docker-compose.yml exposed",
      check: "No docker-compose.yml file is reachable",
      paths: [["docker-compose", "/docker-compose.yml"]],
      signal: "dockerCompose",
      severity: "high",
      title: "A docker-compose.yml file is publicly reachable",
      rationale:
        "docker-compose.yml often contains database credentials, internal service names, environment variables, and container topology. High.",
      fix: "Remove docker-compose.yml from the web root and rotate any credentials it contained.",
      references: [cwe(538, "File and directory information exposure")],
    }),
    exposure({
      id: "active.graphql",
      name: "GraphQL interactive playground exposed",
      check: "No public GraphQL IDE/playground is exposed",
      paths: [["graphql", "/graphql"]],
      signal: "graphqlPlayground",
      severity: "low",
      title: "An interactive GraphQL playground is publicly reachable",
      rationale:
        "Public GraphiQL or GraphQL Playground interfaces typically indicate introspection is enabled and make schema enumeration trivial. Low.",
      fix: "Disable GraphiQL/Playground and schema introspection in production unless the GraphQL API is intentionally public.",
      references: [cwe(200, "Information exposure")],
    }),
    {
      id: "active.ds-store",
      category: "Exposure",
      name: "Finder metadata exposed",
      check: "No .DS_Store file is served",
      rationale:
        "A served .DS_Store lists the names of files in the directory, which can reveal pages and backups you did not link to. Low.",
      fix: "Remove .DS_Store files and block them at the server.",
      references: [cwe(527, "Exposure of version-control directory")],
      reproduce: (h) => `curl -sI https://${h}/.DS_Store`,
      evaluate: (c) => {
        const na = noActive(c);
        if (na) return na;
        const p = find(c, "ds-store");
        if (p && p.status === 200 && p.signals.dsStore)
          return hit("low", "A .DS_Store file lists directory contents", [["Path", "/.DS_Store"]]);
        return inconclusivePath(p, "/.DS_Store") ?? pass("No .DS_Store file is served.");
      },
    },
    {
      id: "dns.takeover",
      category: "DNS",
      name: "Subdomain can be taken over",
      check: "No dangling CNAME points at a claimable service",
      rationale:
        'The hostname\'s CNAME points at a provider that currently serves an "unclaimed" page, so someone else could register that resource and serve their content from your hostname. High, and detected read-only: Aegis never claims anything.',
      fix: "Remove the CNAME, or recreate the resource it points to on the provider.",
      references: [owasp("attacks/Subdomain_takeover", "Subdomain takeover")],
      reproduce: (h) => `dig +short ${h} CNAME`,
      evaluate: (c) => {
        const { dns, http, https, tls } = c.result;
        if (dns.status === "error") return unknown("The resolver did not answer.");
        if (dns.cnameChain.length === 0) return pass("There is no CNAME.");
        const titles = [https.title, http.title].filter(Boolean).join("\n");
        const t = matchTakeover(dns.cnameChain, titles, c.result.active?.bodySnippet ?? "");
        if (t)
          return hit(t.severity, `Subdomain takeover possible via ${t.service}`, [
            ["CNAME chain", [c.result.hostname, ...dns.cnameChain].join(" → ")],
            ["Service", t.service],
            ["Claimable target", t.via],
          ]);
        if (dns.status === "nxdomain" || (tls.status === "refused" && http.status === "refused"))
          return pass("The CNAME target does not serve a claimable page.");
        if (https.status !== "ok" && http.status !== "ok")
          return unknown("No HTTP response was received to check for takeover fingerprints.");
        return pass("The CNAME target does not look claimable.");
      },
    },
    {
      id: "software.known-vuln",
      category: "Software",
      name: "Software with known vulnerabilities",
      check: "No disclosed software version matches a known vulnerability",
      rationale:
        "A version in a response header can be matched to published vulnerabilities, including ones attackers actively use (CISA KEV). This is based on the banner, which can be stale or forged, so it is reported as likely, not confirmed.",
      fix: "Confirm the version actually running, then patch to a fixed release. Treat any actively-exploited (KEV) match as urgent once confirmed. Removing the banner hides the signal but does not fix the flaw.",
      references: [
        {
          label: "CISA Known Exploited Vulnerabilities",
          url: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        },
      ],
      reproduce: (h) => `curl -sSI https://${h}/ | grep -iE "server|x-powered-by"`,
      evaluate: (c) => {
        const headerBanners = [c.result.https, c.result.http]
          .flatMap((r) => [
            r.headers?.server ?? [],
            r.headers?.["x-powered-by"] ?? [],
            r.headers?.["x-aspnet-version"] ?? [],
            r.headers?.["x-generator"] ?? [],
          ])
          .flat();
        const portBanners = (c.result.ports ?? [])
          .filter((p) => p.status === "open" && p.banner)
          .map((p) => p.banner as string);
        const techBanners = c.result.crawl?.technologies ?? [];
        const banners = [...headerBanners, ...portBanners, ...techBanners];
        if (banners.length === 0) return unknown("No software version was disclosed.");
        const m = matchKnownVulns(banners);
        if (m.length === 0) return pass("No disclosed version matches the known-vulnerability set.");
        const worst: Severity = m.some((x) => x.severity === "critical")
          ? "critical"
          : m.some((x) => x.severity === "high")
            ? "high"
            : "medium";
        return hit(
          worst,
          `${m.length} known ${m.length === 1 ? "vulnerability" : "vulnerabilities"} in disclosed software`,
          m.map((x) => [`${x.id}${x.kev ? " (actively exploited)" : ""}`, `${x.product} ${x.version}: ${x.title}`]),
        );
      },
    },
  ];
}
