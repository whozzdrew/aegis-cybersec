import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  all,
  Client,
  compare,
  finished,
  type Json,
  PASSWORD,
  ROOT,
  type Stack,
  scan,
  setup,
  sleep,
  startStack,
  until,
} from "./harness";

const at = (l: string) => `${l}.${ROOT}`;

const EXPECTED: Record<string, { source: string; findings: string[] }> = {
  [ROOT]: { source: "root", findings: ["dns.caa", "email.dmarc", "http.security_headers"] },
  [at("www")]: { source: "certificate_transparency", findings: [] },
  [at("api")]: { source: "certificate_transparency", findings: ["tls.expiry"] },
  [at("shop")]: {
    source: "certificate_transparency",
    findings: ["http.cleartext", "http.cookies", "http.csp", "http.security_headers"],
  },
  [at("staging")]: {
    source: "certificate_transparency",
    findings: [
      "exposure.nonprod",
      "http.csp",
      "http.framing",
      "http.hsts",
      "http.listing",
      "http.nosniff",
      "http.security_headers",
    ],
  },
  [at("legacy")]: {
    source: "certificate_transparency",
    findings: [
      "http.csp",
      "http.disclosure",
      "http.framing",
      "http.hsts",
      "http.nosniff",
      "http.security_headers",
      "software.known-vuln",
      "tls.expiry",
      "tls.legacy",
    ],
  },
  [at("orders-eu")]: {
    source: "certificate_transparency",
    findings: ["http.disclosure", "software.known-vuln"],
  },
  [at("old-blog")]: { source: "certificate_transparency", findings: ["dns.dangling"] },
  [at("vpn")]: { source: "common_name", findings: ["http.security_headers", "tls.untrusted"] },
  [at("internal")]: { source: "common_name", findings: ["dns.private_address"] },
  [at("mail")]: { source: "common_name", findings: [] },
  [at("ns1")]: { source: "reference", findings: [] },
};

let s: Stack;
let c: Client;
let org: string;
let domain: string;
let first: Json;

beforeAll(async () => {
  // This suite asserts exact passive-scan traffic and findings, so active checks
  // are off here. The active layer is covered in active.test.ts.
  // The checks that reach beyond ports 80 and 443 are off here, so this file
  // keeps asserting on exact traffic and counts for the core scan flow. The
  // active, port and crawl layers have their own file.
  s = await startStack({ AEGIS_ACTIVE_CHECKS: "false", AEGIS_PORT_SCAN: "false", AEGIS_CRAWL_ENABLED: "false" });
});
afterAll(() => s?.stop());

const settings = (body: Json) => c.ok("PATCH", `${org}/domains/${domain}`, body);
const findings = async () => {
  const by: Record<string, string[]> = {};
  for (const f of await all(c, `${org}/findings?status=open,acknowledged,accepted`))
    by[f.hostname] = [...(by[f.hostname] ?? []), f.ruleId];
  for (const v of Object.values(by)) v.sort();
  return by;
};
const finding = async (host: string, rule: string) => {
  const f = (await all(c, `${org}/findings?status=open,acknowledged,accepted,resolved&rule=${rule}`)).find(
    (x) => x.hostname === host,
  );
  if (!f) throw new Error(`no ${rule} finding on ${host}`);
  return c.ok("GET", `${org}/findings/${f.id}`);
};
const asset = async (host: string) =>
  c.ok("GET", `${org}/assets/${(await all(c, `${org}/assets?q=${host}`)).find((a) => a.hostname === host).id}`);
const receipts = (id: string) => all(c, `${org}/scans/${id}/receipts`);
const connections = () => s.lab.hits.filter((h) => h.kind === "tcp");
/** Every name the lab was asked about or addressed as. Bare port 80 connections carry none. */
const names = () => new Set(s.lab.hits.map((h) => (h.kind === "dns" ? h.name : h.host)).filter(Boolean));

describe("from first run to monitoring", () => {
  it("sets up the first account once", async () => {
    c = new Client();
    expect((await c.call("GET", "/status")).body).toEqual({ needsSetup: true, emailConfigured: false });
    expect(
      (await c.call("POST", "/auth/setup", { email: "a@example.com", password: "short", name: "A", organization: "O" }))
        .status,
    ).toBe(400);
    ({ owner: c, org } = await setup());
    expect((await c.call("GET", "/status")).body.needsSetup).toBe(false);
    const again = await new Client().call("POST", "/auth/setup", {
      email: "b@example.com",
      password: PASSWORD,
      name: "B",
      organization: "O",
    });
    expect(again).toMatchObject({ status: 409, body: { error: { code: "already_set_up" } } });
  });

  it("refuses shared suffixes, addresses and overlapping domains", async () => {
    expect((await c.call("POST", `${org}/domains`, { domain: "co.uk" })).status).toBe(400);
    expect((await c.call("POST", `${org}/domains`, { domain: "10.0.0.1" })).status).toBe(400);
    // Added twice at the same moment, exactly one may win.
    const both = await Promise.all(
      [ROOT, at("shop"), at("api"), ROOT].map((d) => c.call("POST", `${org}/domains`, { domain: d })),
    );
    const roots = (await c.ok("GET", `${org}/domains`)).map((d: Json) => d.root) as string[];
    expect(roots.some((a) => roots.some((b) => a !== b && a.endsWith(`.${b}`)))).toBe(false);
    expect(both.filter((r) => r.status === 200).length).toBe(roots.length);
    for (const d of await c.ok("GET", `${org}/domains`)) await c.ok("DELETE", `${org}/domains/${d.id}`);
    domain = (await c.ok("POST", `${org}/domains`, { domain: `https://${ROOT.toUpperCase()}/` })).id;
    expect((await c.call("POST", `${org}/domains`, { domain: at("shop") })).body.error.code).toBe("overlap");
  });

  it("does not scan before ownership is proven, and sends nothing", async () => {
    s.lab.clear();
    expect(await c.call("POST", `${org}/scans`, { domainId: domain })).toMatchObject({
      status: 409,
      body: { error: { code: "not_authorized" } },
    });
    expect((await c.call("POST", `${org}/assets`, { hostname: at("shop") })).status).toBe(409);
    await s.tick();
    await sleep(3500);
    expect(s.lab.hits).toEqual([]);
    expect((await c.ok("GET", `${org}/scans`)).total).toBe(0);
  });

  it("verifies only when the right TXT record is published", async () => {
    const d = await c.ok("GET", `${org}/domains/${domain}`);
    const { name, value } = d.verification.dns;
    const verify = () => c.ok("POST", `${org}/domains/${domain}/verify`, { method: "dns" });
    expect(await verify()).toMatchObject({ verified: false, detail: expect.stringContaining("No TXT record") });
    s.lab.publishOwnership("aegis-verify=someone-elses-token");
    expect(await verify()).toMatchObject({ verified: false, detail: expect.stringContaining("does not match") });
    s.lab.setOutage({ dns: "servfail" });
    expect(await verify()).toMatchObject({ verified: false, detail: expect.stringContaining("could not answer") });
    s.lab.setOutage({ dns: "ok" });
    // The value must sit at the challenge name itself, not behind a CNAME.
    s.lab.setDns(name, "TXT", null);
    s.lab.setDns("elsewhere.test", "TXT", [value]);
    s.lab.setDns(name, "CNAME", ["elsewhere.test"]);
    expect((await verify()).verified).toBe(false);
    s.lab.setDns(name, "CNAME", null);
    expect((await c.ok("GET", `${org}/domains/${domain}`)).status).toBe("pending");
    // Only the challenge was looked up, and that is on record too.
    expect(names()).toEqual(new Set([name]));
    const { claimed, received } = compare(await all(c, `${org}/domains/${domain}/receipts`), s.lab.hits);
    expect(received).toEqual(claimed);

    s.lab.publishOwnership(value);
    await settings({ maxRps: 10 });
    expect((await verify()).verified).toBe(true);
  });

  it("discovers every host and says how each was found", async () => {
    s.lab.clear();
    first = await scan(c, org, domain);
    const assets = await all(c, `${org}/assets`);
    expect(Object.fromEntries(assets.map((a) => [a.hostname, a.source]))).toEqual(
      Object.fromEntries(Object.entries(EXPECTED).map(([h, e]) => [h, e.source])),
    );
    expect(assets.filter((a) => a.state !== "active")).toEqual([]);
    expect((await asset(at("ns1"))).provenance.detail).toBe(`Name server of ${ROOT}`);
    expect(first.stats).toMatchObject({
      newAssets: 12,
      probed: 12,
      total: 12,
      failedHosts: 0,
      wildcard: false,
      truncated: 0,
      warnings: [],
      sources: { certificateTransparency: { status: "ok" }, commonNames: { status: "ok" } },
    });
  });

  it("reports exactly the problems each host has", async () => {
    expect(await findings()).toEqual(
      Object.fromEntries(
        Object.entries(EXPECTED)
          .filter(([, e]) => e.findings.length)
          .map(([h, e]) => [h, e.findings]),
      ),
    );
    expect(await finding(at("legacy"), "tls.expiry")).toMatchObject({
      severity: "high",
      title: "Certificate expired 34 days ago",
      risk: 65,
    });
    expect(await finding(at("legacy"), "tls.legacy")).toMatchObject({
      severity: "medium",
      title: "Server accepts TLS 1.1",
    });
    expect(await finding(at("api"), "tls.expiry")).toMatchObject({
      severity: "medium",
      title: "Certificate expires in 10 days",
    });
    expect((await finding(at("shop"), "http.cookies")).evidence).toEqual([
      { label: "cart", value: "missing Secure, HttpOnly" },
    ]);
    expect((await finding(at("vpn"), "tls.untrusted")).title).toBe("Certificate is self-signed");
    const f = await finding(at("old-blog"), "dns.dangling");
    expect(f.evidence[0].value).toBe(`${at("old-blog")} → aegis-lab-blog.hosting.test`);
    expect(f.riskSteps.reduce((n: number, x: Json) => n + x.delta, 0)).toBe(f.risk);
  });

  it("has a receipt for everything the lab received", async () => {
    const r = await receipts(first.id);
    expect(r.length).toBe(first.stats.requests);
    const { claimed, received } = compare(r, s.lab.hits);
    expect(received).toEqual(claimed);
    const requests = s.lab.hits.filter((h) => h.kind === "request");
    expect(requests.length).toBeGreaterThan(15);
    for (const q of requests)
      expect(q).toMatchObject({ method: "GET", scan: first.id, userAgent: expect.stringMatching(/^Aegis\//) });
    expect(new Set(requests.map((q) => q.path))).toEqual(new Set(["/", "/.well-known/security.txt"]));
  });

  it("never connects to a private address or asks about a name outside the domain", async () => {
    const r = await receipts(first.id);
    const internal = r.filter((x) => x.host === at("internal"));
    expect(internal.length).toBeGreaterThan(0);
    expect(internal.filter((x) => x.proto !== "dns")).toEqual([]);
    expect(r.filter((x) => x.address && !x.address.startsWith("127."))).toEqual([]);
    expect(r.filter((x) => x.host !== ROOT && !x.host.endsWith(`.${ROOT}`))).toEqual([]);
  });

  it("records nothing when nothing changed", async () => {
    const again = await scan(c, org, domain);
    expect(again).toMatchObject({ changes: [], events: [] });
    expect(again.stats).toMatchObject({ newAssets: 0, changes: 0, probed: 12 });
  });

  it("finds assets by tag and owner", async () => {
    await c.ok("PATCH", `${org}/assets/${(await asset(at("shop"))).id}`, { tags: ["Payments"], owner: "Team Cart" });
    for (const q of ["payment", "team"])
      expect((await all(c, `${org}/assets?q=${q}`)).map((a) => a.hostname)).toEqual([at("shop")]);
    expect(await all(c, `${org}/assets?q=%25`)).toEqual([]); // wildcards are taken literally
  });

  it("does not score what it could not look at", async () => {
    const o = await c.ok("GET", `${org}/overview`);
    expect([o.scannedAssets, o.unassessedAssets]).toEqual([12, 0]);
    expect(o.changes).toEqual([
      expect.objectContaining({
        title: "12 assets discovered",
        significance: "notable",
        scanId: first.id,
        assetId: null,
        hostname: ROOT,
      }),
    ]);
    expect((await c.ok("GET", `${org}/changes`)).total).toBe(12);
  });

  it("detects changes and resolves what was fixed", async () => {
    s.lab.setSite(at("shop"), {
      cleartext: false,
      headers: { "set-cookie": ["cart=1; Secure; HttpOnly"], "content-security-policy": "default-src 'self'" },
    });
    s.lab.setSite(at("api"), { cert: { expiresInDays: 90 } });
    s.lab.setSite(at("vpn"), { headers: { "content-security-policy": null } });
    s.lab.setSite(at("staging"), { cert: { selfSigned: true } });
    s.lab.setDns(ROOT, "CAA", [{ flags: 0, tag: "issue", value: "ca.test" }]);
    s.lab.setDns(at("legacy"), "A", null);
    const x = await scan(c, org, domain);
    expect(x.changes.map((k: Json) => `${k.hostname}: ${k.title} (${k.significance})`).sort()).toEqual(
      [
        `${ROOT}: CAA policy changed (notable)`,
        `${at("api")}: Certificate renewed (routine)`,
        `${at("legacy")}: Hostname stopped resolving (important)`,
        `${at("shop")}: HTTP redirect target changed (important)`,
        `${at("shop")}: HTTP status changed (notable)`,
        `${at("shop")}: content-security-policy header added (notable)`,
        `${at("staging")}: Certificate reissued by a different authority (important)`,
        `${at("vpn")}: content-security-policy header removed (important)`,
      ].sort(),
    );
    const kinds = (k: string) =>
      x.events
        .filter((e: Json) => e.kind === k)
        .map((e: Json) => `${e.hostname} ${e.title}`)
        .sort();
    expect(kinds("resolved").length).toBe(3 + 1 + 1 + 8); // shop, api, the root's CAA, legacy
    // legacy has 9 findings but one is software.known-vuln, which cannot run
    // against a name that no longer resolves and so stays open as unknown.
    expect(kinds("opened")).toEqual([
      `${at("staging")} Certificate is self-signed`,
      `${at("vpn")} No Content Security Policy`,
    ]);
    expect(await finding(at("shop"), "http.cleartext")).toMatchObject({
      status: "resolved",
      resolution: "Plain HTTP redirects to HTTPS.",
    });
    expect(await finding(at("legacy"), "tls.expiry")).toMatchObject({
      status: "resolved",
      resolution: "The hostname no longer resolves.",
    });
    expect((await all(c, `${org}/assets?state=gone`)).map((a: Json) => a.hostname)).toEqual([at("legacy")]);
  });

  it("reopens a finding that comes back and ranks it higher", async () => {
    s.lab.setSite(at("shop"), { cleartext: true });
    const x = await scan(c, org, domain);
    expect(x.events).toEqual([expect.objectContaining({ kind: "reopened", hostname: at("shop") })]);
    const f = await finding(at("shop"), "http.cleartext");
    expect(f).toMatchObject({ status: "open", regressed: true, risk: 45, resolution: null });
    expect(f.events.map((e: Json) => e.kind)).toEqual(["reopened", "resolved", "opened"]);
  });

  it("returns an expired acceptance to the queue and says so", async () => {
    const f = await finding(at("shop"), "http.cleartext");
    const path = `${org}/findings/${f.id}`;
    expect((await c.call("PATCH", path, { status: "accepted", note: "Until the redesign" })).body.error.code).toBe(
      "expiry_required",
    );
    await c.ok("PATCH", path, {
      status: "accepted",
      note: "Until the redesign",
      acceptedUntil: new Date(Date.now() + 86_400_000).toISOString(),
    });
    await s.db.query("update findings set accepted_until = now() - interval '1 second' where id = $1", [f.id]);
    await s.tick();
    const again = await until("the acceptance to lapse", async () => {
      const y = await c.ok("GET", path);
      return y.status === "open" && y;
    });
    expect(again.events[0]).toMatchObject({ kind: "reopened", actor: "system", note: "The risk acceptance expired." });
  });

  it("does not mistake an outage for a fix or a change", async () => {
    const before = await findings();
    const posture = async () => (await c.ok("GET", `${org}/overview`)).posture;
    const score = await posture();
    for (const outage of [{ dns: "servfail" }, { web: "reset" }] as const) {
      s.lab.setOutage({ dns: "ok", web: "ok", ...outage });
      const x = await scan(c, org, domain);
      expect(x, JSON.stringify(outage)).toMatchObject({ changes: [], events: [] });
      expect(await findings()).toEqual(before);
      expect((await finding(at("shop"), "http.cleartext")).unverifiedReason).toBe("No answer on port 80.");
      expect(await posture()).toBeLessThanOrEqual(score);
      if ("dns" in outage) {
        expect(x.stats.sources.commonNames.status).toBe("unavailable");
        expect(x.stats.warnings[0]).toMatch(/Ownership could not be confirmed/);
        // Hosts with nothing against them and nothing seen are not counted as perfect.
        expect((await c.ok("GET", `${org}/overview`)).unassessedAssets).toBeGreaterThan(0);
      }
    }
    // A server error is a real answer, so the status is recorded, but nothing is concluded from the error page.
    s.lab.setOutage({ dns: "ok", web: "503" });
    const x = await scan(c, org, domain);
    expect(x.events).toEqual([]);
    expect(new Set(x.changes.map((k: Json) => k.title))).toEqual(
      new Set(["HTTP status changed", "HTTPS status changed"]),
    );
    expect(await findings()).toEqual(before);
    s.lab.setOutage({ web: "ok" });
    await scan(c, org, domain);
    expect(await findings()).toEqual(before);
    expect((await finding(at("shop"), "http.cleartext")).unverifiedReason).toBeNull();
  });

  it("copes with hostile and oversized DNS data", async () => {
    s.lab.setDns(at("api"), "TXT", [
      Buffer.from("a\0b"),
      "x".repeat(250),
      ...Array.from({ length: 6 }, (_, i) => `${i}`.repeat(250)),
    ]);
    s.lab.setDns(at("api"), "CAA", [{ flags: 0, tag: "is\0sue", value: "ca\0.test" }]);
    s.lab.setDns(at("evil"), "CNAME", ["we\0ird.hosting.test"]);
    s.lab.setLoggedNames([at("evil")]);
    s.lab.clear();
    const x = await scan(c, org, domain);
    expect(x.stats).toMatchObject({ failedHosts: 0, newAssets: 1 });
    expect((await finding(at("evil"), "dns.dangling")).evidence[0].value).toContain("we\\000ird.hosting.test");
    expect((await asset(at("api"))).observation.result.dns.records.TXT).toContain("ab");
    // The long answer needed TCP, and that second exchange has its own receipt.
    const { claimed, received } = compare(await receipts(x.id), s.lab.hits);
    expect(received).toEqual(claimed);
    expect(received[`dns ${at("api")} TXT over TCP`]).toBe(1);
    s.lab.setDns(at("evil"), "CNAME", null);
  });

  it("keeps going when one host fails, and still accounts for its traffic", async () => {
    const { id } = await asset(at("api"));
    await s.db.query(
      `create function sabotage() returns trigger language plpgsql as $$ begin raise exception 'disk on fire'; end $$`,
    );
    await s.db.query(
      `create trigger sabotage before insert on observations for each row when (new.asset_id = '${id}') execute function sabotage()`,
    );
    s.lab.clear();
    const x = await scan(c, org, domain);
    await s.db.query("drop trigger sabotage on observations");
    expect(x.stats).toMatchObject({
      failedHosts: 1,
      probed: x.stats.total - 1,
      warnings: [`${at("api")} could not be checked: disk on fire`],
    });
    const { claimed, received } = compare(await receipts(x.id), s.lab.hits);
    expect(received).toEqual(claimed);
  });

  it("does not turn a wildcard record into assets", async () => {
    s.lab.setDns(`*.${ROOT}`, "A", ["127.0.0.25"]);
    s.lab.setDns(at("grafana"), "A", ["127.0.0.26"]);
    s.lab.setLoggedNames([at("retired-2019")]);
    const x = await scan(c, org, domain);
    expect(x.stats.wildcard).toBe(true);
    // One name is in a certificate, the other answers differently from the wildcard.
    expect(
      x.changes
        .filter((k: Json) => k.title === "Asset discovered")
        .map((k: Json) => k.hostname)
        .sort(),
    ).toEqual([at("grafana"), at("retired-2019")]);
    s.lab.setDns(`*.${ROOT}`, "A", null);
    s.lab.setDns(at("grafana"), "A", null);
  });

  it("honours an exclusion", async () => {
    expect((await c.call("PATCH", `${org}/domains/${domain}`, { exclude: ["example.org"] })).status).toBe(400);
    await settings({ exclude: [at("staging")] });
    s.lab.clear();
    const x = await scan(c, org, domain);
    expect([...names()].filter((n) => n.endsWith(at("staging")))).toEqual([]);
    expect((await receipts(x.id)).filter((r) => r.host.endsWith(at("staging")))).toEqual([]);
    expect((await findings())[at("staging")]).toBeUndefined();
    await settings({ exclude: [] });
    expect((await findings())[at("staging")]?.length).toBeGreaterThan(0);
  });

  it("keeps to the configured pace, and applies an exclusion to a scan already running", async () => {
    await settings({ maxRps: 1 });
    s.lab.clear();
    const { id } = await c.ok("POST", `${org}/scans`, { domainId: domain });
    await until("the first request", () => connections().length > 0);
    // Probing a host starts with its full set of DNS lookups, so a host without them has not been started.
    const started = new Set(s.lab.hits.flatMap((h) => (h.kind === "dns" && h.type === "NS" ? [h.name] : [])));
    const later = ["www", "api", "shop", "staging", "orders-eu", "vpn"]
      .map(at)
      .filter((h) => !started.has(h))
      .at(-1) as string;
    expect(later).toBeDefined();
    await settings({ exclude: [later] });
    const x = await finished(c, org, id);
    expect(x).toMatchObject({ status: "completed", stats: { failedHosts: 0 } });
    expect(s.lab.hits.filter((h) => h.kind !== "dns" && h.host === later)).toEqual([]);
    const { claimed, received } = compare(await receipts(id), s.lab.hits);
    expect(received).toEqual(claimed);
    const times = connections().map((h) => h.at);
    expect(((times.at(-1) as number) - (times[0] as number)) / (times.length - 1)).toBeGreaterThan(950);
    // Waiting for a turn must not look like a failed check.
    expect((await asset(ROOT)).observation).toMatchObject({
      scanId: id,
      result: {
        http: { status: "ok" },
        https: { status: "ok" },
        tls: { status: "ok" },
        securityTxt: { status: "present" },
      },
    });
    await settings({ exclude: [] });
  }, 120_000);

  it("stops a running scan when the domain is paused, and accounts for what was sent", async () => {
    s.lab.clear();
    const { id } = await c.ok("POST", `${org}/scans`, { domainId: domain });
    expect((await c.call("POST", `${org}/scans`, { domainId: domain })).body.error.code).toBe("in_progress");
    await until("some requests", () => connections().length >= 3);
    await settings({ paused: true });
    expect((await finished(c, org, id, 10_000)).status).toBe("cancelled");
    const n = s.lab.hits.length;
    await sleep(4000);
    expect(s.lab.hits.length).toBe(n);
    expect(compare(await receipts(id), s.lab.hits).unaccounted).toEqual([]);
    expect((await c.call("POST", `${org}/scans`, { domainId: domain })).body.error.code).toBe("paused");
    await settings({ paused: false });
    await c.ok("PATCH", org, { paused: true });
    expect((await c.call("POST", `${org}/scans`, { domainId: domain })).body.error.code).toBe("paused");
    await c.ok("PATCH", org, { paused: false });
  });

  it("cancels a scan on request, even while a host is not answering", async () => {
    await settings({ maxRps: 10 });
    s.lab.setOutage({ web: "hang" });
    s.lab.clear();
    const { id } = await c.ok("POST", `${org}/scans`, { domainId: domain });
    await until("a request", () => connections().length > 0);
    await c.ok("POST", `${org}/scans/${id}/cancel`);
    await sleep(3500);
    const n = s.lab.hits.length;
    await sleep(3000);
    expect(s.lab.hits.length).toBe(n);
    const x = await c.ok("GET", `${org}/scans/${id}`);
    expect(x.status).toBe("cancelled");
    expect(x.stats.requests).toBe((await receipts(id)).length);
    const web = (await receipts(id)).filter((r) => r.proto !== "dns" && r.outcome !== "refused");
    expect(web.length).toBeGreaterThanOrEqual(connections().length);
    s.lab.setOutage({ web: "ok" });
  });

  it("scans on schedule", async () => {
    // Only the clock is moved; the worker does the rest.
    await s.db.query("update domains set next_scan_at = now() - interval '1 minute'");
    await s.tick();
    const x = await until("a scheduled scan", async () =>
      (await c.ok("GET", `${org}/scans`)).items.find(
        (i: Json) => i.trigger === "scheduled" && i.status === "completed",
      ),
    );
    expect(x.requestedBy).toBe("schedule");
  });

  it("will not trade DNS verification for the weaker file check", async () => {
    expect(await c.call("POST", `${org}/domains/${domain}/verify`, { method: "http" })).toMatchObject({
      status: 409,
      body: { error: { code: "already_verified" } },
    });
  });

  it("gives a missing record a grace period", async () => {
    const status = async () => c.ok("GET", `${org}/domains/${domain}`);
    const value = (await status()).verification.dns.value;
    s.lab.publishOwnership(null);
    expect((await scan(c, org, domain)).stats.warnings[0]).toMatch(/No TXT record/);
    const since = (await status()).firstMissingAt;
    expect(since).toBeTruthy();
    await scan(c, org, domain);
    expect(await status()).toMatchObject({ status: "verified", firstMissingAt: since });
    s.lab.publishOwnership(value);
    await scan(c, org, domain);
    expect((await status()).firstMissingAt).toBeNull();
  });

  it("stops scanning when ownership lapses, but not because a resolver failed", async () => {
    await s.reconfigure({ AEGIS_PROOF_GRACE_HOURS: "0" });
    const status = async () => (await c.ok("GET", `${org}/domains/${domain}`)).status;
    s.lab.setOutage({ dns: "servfail" });
    await scan(c, org, domain);
    expect(await status()).toBe("verified");
    s.lab.setOutage({ dns: "ok" });
    s.lab.publishOwnership(null);
    s.lab.clear();
    expect((await scan(c, org, domain, "failed")).error).toMatch(/lapsed/);
    expect(names()).toEqual(new Set([`_aegis-challenge.${ROOT}`]));
    expect(await status()).toBe("lapsed");
    s.lab.clear();
    expect((await c.call("POST", `${org}/scans`, { domainId: domain })).body.error.code).toBe("not_authorized");
    await s.db.query("update domains set next_scan_at = now() - interval '1 minute'");
    await s.tick();
    await sleep(3500);
    expect(s.lab.hits).toEqual([]);
  });

  it("limits file verification to the root host", async () => {
    const d = await c.ok("GET", `${org}/domains/${domain}`);
    const verify = () => c.ok("POST", `${org}/domains/${domain}/verify`, { method: "http" });
    expect((await verify()).verified).toBe(false);
    s.lab.publishOwnership(d.verification.http.content, "http");
    s.lab.clear();
    expect((await verify()).verified).toBe(true);
    const x = await scan(c, org, domain);
    expect(x.stats).toMatchObject({ probed: 1, sources: { subdomains: { status: "disabled" } } });
    expect(names()).toEqual(new Set([ROOT]));
  });
});
