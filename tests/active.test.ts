import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { LAB_DB_PASSWORD, LAB_ENV_SECRET } from "../lab/hosts";
import { addVerified, all, type Client, type Json, ROOT, type Stack, scan, setup, startStack } from "./harness";

const at = (l: string) => `${l}.${ROOT}`;

// Rules that need the prober's active inspection (allowlist GETs + root snippet):
// the path exposures and takeover. software.known-vuln is banner-based (passive)
// and fires without inspection, so it is listed separately.
const INSPECTION_GATED = new Set([
  "active.env",
  "active.git",
  "active.backup",
  "active.wp-config",
  "active.actuator",
  "active.phpinfo",
  "active.server-status",
  "active.api-doc",
  "active.ds-store",
  "dns.takeover",
]);
/** The whole active-detection layer, including the banner-based CVE check. */
const ACTIVE_RULES = new Set([...INSPECTION_GATED, "software.known-vuln"]);

/** The compiled-in allowlist of extra GETs (spec/inspect-paths.json). */
const ALLOWLIST = [
  "/.git/HEAD",
  "/.git/config",
  "/.env",
  "/.env.production",
  "/actuator/env",
  "/server-status",
  "/phpinfo.php",
  "/info.php",
  "/.DS_Store",
  "/backup.zip",
  "/database.sql",
  "/dump.sql",
  "/wp-config.php.bak",
  "/swagger.json",
  "/openapi.json",
];

/**
 * Exactly which active-layer findings each armed host should produce.
 *
 * Several hosts carry a `Server` header with a version in it, so they match
 * the known-vulnerability signatures as well as whatever they were set up to
 * demonstrate. That is the catalogue working, not noise: if a host here stops
 * matching, either its header or the signature set changed.
 */
const EXPECTED: Record<string, string[]> = {
  [at("env-leak")]: ["active.env"],
  [at("repo")]: ["active.git"],
  [at("backups")]: ["active.backup"],
  [at("actuator")]: ["active.actuator"],
  [at("phpinfo")]: ["active.phpinfo", "software.known-vuln"],
  [at("status")]: ["active.server-status", "software.known-vuln"],
  [at("takeover")]: ["dns.takeover"],
  [at("outdated")]: ["software.known-vuln"],
  [at("legacy")]: ["software.known-vuln"],
  [at("orders-eu")]: ["software.known-vuln"],
};

let s: Stack;
let c: Client;
let org: string;
let domain: string;

beforeAll(async () => {
  // Active checks ON (the product default): the scan grant carries the "inspect"
  // op and the prober GETs the fixed allowlist on every host.
  s = await startStack();
  ({ owner: c, org } = await setup());
  domain = await addVerified(s, c, org);
  await s.lab.armVuln(true); // add the deliberately-vulnerable hosts
}, 120_000);
afterAll(() => s?.stop());

/** host -> sorted matching ruleIds, across all open findings. */
const activeByHost = async (client = c, o = org, rules = ACTIVE_RULES) => {
  const by: Record<string, string[]> = {};
  for (const f of await all(client, `${o}/findings?status=open,acknowledged,accepted`))
    if (rules.has(f.ruleId)) by[f.hostname] = [...(by[f.hostname] ?? []), f.ruleId];
  for (const v of Object.values(by)) v.sort();
  return by;
};
const findingOn = async (host: string, rule: string, client = c, o = org) => {
  const f = (await all(client, `${o}/findings?status=open,acknowledged,accepted,resolved&rule=${rule}`)).find(
    (x) => x.hostname === host,
  );
  if (!f) throw new Error(`no ${rule} finding on ${host}`);
  return client.ok("GET", `${o}/findings/${f.id}`);
};
const assetOf = async (host: string) =>
  c.ok("GET", `${org}/assets/${(await all(c, `${org}/assets?q=${host}`)).find((a) => a.hostname === host).id}`);

describe("active exposure detection", () => {
  let first: Json;

  it("finds exactly the expected active findings on the expected hosts", async () => {
    first = await scan(c, org, domain);
    expect(await activeByHost()).toEqual(EXPECTED);
    // The known-vuln banner is Apache/2.4.49, an actively-exploited (KEV) CVE.
    const vuln = await findingOn(at("outdated"), "software.known-vuln");
    expect(vuln.severity).toBe("critical");
    expect(JSON.stringify(vuln.evidence)).toContain("CVE-2021-41773");
    const take = await findingOn(at("takeover"), "dns.takeover");
    expect(take.title).toContain("AWS S3");
  }, 180_000);

  it("records the .env key names but never a secret value", async () => {
    const finding = await findingOn(at("env-leak"), "active.env");
    const asset = await assetOf(at("env-leak"));
    const receipts = await all(c, `${org}/scans/${first.id}/receipts`);
    const blob = JSON.stringify({ finding, asset, receipts });
    // Key NAMES are surfaced as evidence...
    expect(JSON.stringify(finding.evidence)).toContain("AWS_SECRET_ACCESS_KEY");
    expect(JSON.stringify(finding.evidence)).toContain("DB_PASSWORD");
    // ...but no secret VALUE appears anywhere Aegis stored.
    expect(blob).not.toContain(LAB_ENV_SECRET);
    expect(blob).not.toContain(LAB_DB_PASSWORD);
    // The prober did fetch /.env (so the finding is real, not injected).
    expect(receipts.some((r: Json) => r.detail === "GET /.env" && r.host === at("env-leak"))).toBe(true);
  }, 60_000);

  it("buckets findings into urgent / high / later with core tierOf", async () => {
    const t = await c.ok("GET", `${org}/triage`);
    const tierOf: Record<string, string> = {};
    for (const bucket of ["urgent", "high", "later"] as const)
      for (const item of t[bucket]) tierOf[`${item.hostname}:${item.ruleId}`] = item.tier;
    // Exploitable, directly observed → urgent (KEV critical known-vuln included).
    for (const [host, rule] of [
      [at("env-leak"), "active.env"],
      [at("repo"), "active.git"],
      [at("backups"), "active.backup"],
      [at("takeover"), "dns.takeover"],
      [at("outdated"), "software.known-vuln"],
    ])
      expect(tierOf[`${host}:${rule}`], `${host}:${rule}`).toBe("urgent");
    // Serious but config-level / conditional → high.
    for (const [host, rule] of [
      [at("actuator"), "active.actuator"],
      [at("phpinfo"), "active.phpinfo"],
      [at("status"), "active.server-status"],
    ])
      expect(tierOf[`${host}:${rule}`], `${host}:${rule}`).toBe("high");
    expect(t.counts.urgent).toBe(t.urgent.length);
    expect(t.counts.urgent).toBeGreaterThanOrEqual(5);
  });

  it("summarises the scan with an urgent headline", async () => {
    const scanDetail = await c.ok("GET", `${org}/scans/${first.id}`);
    expect(scanDetail.summary.counts.urgent).toBeGreaterThanOrEqual(5);
    expect(scanDetail.summary.headline).toContain("attacker would hit first");
    expect(scanDetail.summary.headline).toContain(String(scanDetail.summary.counts.urgent));
  });

  it("leaves active checks passing (never unknown) on a host that 404s the allowlist", async () => {
    const root = await assetOf(ROOT);
    const activeChecks = root.checks.filter((k: Json) => k.rule.startsWith("active."));
    expect(activeChecks.length).toBeGreaterThan(0);
    expect(activeChecks.every((k: Json) => k.state === "pass")).toBe(true);
  });

  it("resolves an exposure once it is fixed and the host is rescanned", async () => {
    expect((await findingOn(at("env-leak"), "active.env")).status).toBe("open");
    s.lab.setFile(at("env-leak"), "/.env", null); // the operator removes the file
    await scan(c, org, domain);
    expect(await findingOn(at("env-leak"), "active.env")).toMatchObject({
      status: "resolved",
      resolution: "No .env file is reachable.",
    });
  }, 180_000);

  it("runs no active checks and finds no exposures when AEGIS_ACTIVE_CHECKS is off", async () => {
    await s.reconfigure({ AEGIS_ACTIVE_CHECKS: "false" });
    // A fresh organization (same signed-in user) so no active finding can pre-exist.
    const { id: org2id } = await c.ok("POST", "/orgs", { name: "Passive Co" });
    const org2 = `/orgs/${org2id}`;
    const d2 = await addVerified(s, c, org2);
    const scanDetail = await scan(c, org2, d2);
    // No inspection-gated finding opened (path exposures, takeover). The passive
    // banner CVE check may still fire, since it needs no active inspection.
    expect(await activeByHost(c, org2, INSPECTION_GATED)).toEqual({});
    // And the prober never GET the allowlist: no inspection receipt exists.
    const receipts = await all(c, `${org2}/scans/${scanDetail.id}/receipts`);
    const inspected = receipts.filter((r: Json) => ALLOWLIST.includes(String(r.detail).replace(/^GET /, "")));
    expect(inspected).toEqual([]);
  }, 180_000);
});
