import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  API,
  addVerified,
  all,
  Client,
  invite,
  type Json,
  PASSWORD,
  ROOT,
  type Stack,
  scan,
  setup,
  startStack,
  until,
} from "./harness";

const ROLES = ["viewer", "analyst", "admin", "owner"];

let s: Stack;
let org: string;
let foreignOrg: string;
let doc: Json;
let ids: Record<string, string>;
const people: Record<string, Client> = {};
let outsider: Client;
let foreignToken: Client;

/** Every operation inside an organization, straight from the published API description. */
const operations = () =>
  Object.entries<Json>(doc.paths).flatMap(([path, ops]) =>
    path.includes("{org}")
      ? Object.entries<Json>(ops).map(([method, op]) => ({
          method: method.toUpperCase(),
          path,
          need: /Requires the (\w+) role/.exec(op.description)?.[1] as string,
        }))
      : [],
  );
const kindOf = (path: string) => /\/orgs\/\{org\}\/([\w-]+)/.exec(path)?.[1] ?? "";
const fill = (path: string, orgId: string, id = ids[kindOf(path)]) =>
  path
    .replace("/api/v1", "")
    .replace("{org}", orgId)
    .replace(/\{\w+\}/, id ?? "");
const BODIES: Record<string, Json> = {
  "POST scans": () => ({ domainId: ids.domains }),
  "POST domains": () => ({ method: "dns" }),
  "PATCH members": () => ({ role: "viewer" }),
  "PATCH findings": () => ({ note: "hello" }),
};
const body = (method: string, path: string) =>
  method === "GET" ? undefined : (BODIES[`${method} ${kindOf(path)}`]?.() ?? (method === "PATCH" ? {} : undefined));

beforeAll(async () => {
  s = await startStack({ AEGIS_ACTIVE_CHECKS: "false", AEGIS_PORT_SCAN: "false", AEGIS_CRAWL_ENABLED: "false" });
  ({ owner: (people.owner as Client), org } = (await setup()) as { owner: Client; org: string });
  const owner = people.owner as Client;
  for (const r of ["viewer", "analyst", "admin"]) people[r] = await invite(owner, org, `${r}@example.com`, r);
  const domains = await addVerified(s, owner, org);
  const scans = (await scan(owner, org, domains)).id;
  outsider = await invite(
    owner,
    `/orgs/${(await owner.ok("POST", "/orgs", { name: "Staging area" })).id}`,
    "eve@example.com",
    "viewer",
  );
  foreignOrg = `/orgs/${(await outsider.ok("POST", "/orgs", { name: "Eve Inc" })).id}`;
  foreignToken = new Client((await outsider.ok("POST", `${foreignOrg}/tokens`, { name: "ci", role: "admin" })).token);
  await owner.ok("POST", `${org}/channels`, {
    kind: "webhook",
    name: "hook",
    url: "https://hooks.example.com/secret-path",
  });
  await owner.ok("POST", `${org}/tokens`, { name: "ci", role: "viewer" });
  await owner.ok("POST", `${org}/invites`, { email: "later@example.com", role: "viewer" });
  await owner.ok("POST", `${org}/report-schedules`, { frequency: "weekly", hour: 9, timezone: "America/Mexico_City" });
  const members = await owner.ok("GET", `${org}/members`);
  const reports = await owner.ok("GET", `${org}/reports`);
  ids = {
    domains,
    scans,
    assets: (await all(owner, `${org}/assets`))[0].id,
    findings: (await all(owner, `${org}/findings`))[0].id,
    channels: (await owner.ok("GET", `${org}/channels`)).channels[0].id,
    tokens: (await owner.ok("GET", `${org}/tokens`))[0].id,
    invites: members.invites[0].id,
    members: members.members.find((m: Json) => m.role === "viewer").id,
    reports: (await owner.ok("POST", `${org}/reports`, { days: 7 })).id,
    "report-schedules": reports.schedules[0].id,
  };
  doc = await (await fetch(`${API}/api/openapi.json`)).json();
});
afterAll(() => s?.stop());

describe("API description", () => {
  it("is served and covers the API", () => {
    expect(doc.openapi).toBe("3.1.0");
    expect(operations().length).toBeGreaterThan(35);
    expect(operations().filter((o) => !ROLES.includes(o.need))).toEqual([]);
    expect(doc.paths["/api/v1/orgs/{org}/scans"].post.requestBody.content["application/json"].schema).toMatchObject({
      type: "object",
      required: ["domainId"],
    });
  });
});

describe("tenant isolation", () => {
  const snapshot = async () => {
    const rows = await s.db.query(
      "select (select count(*) from domains) d, (select count(*) from scans) s, (select count(*) from memberships) m, (select count(*) from api_tokens) t, (select count(*) from channels) c, (select count(*) from invites) i, (select count(*) from report_schedules) r, (select count(*) from finding_events) e",
    );
    return rows.rows[0];
  };

  it("hides an organization from other members, other tokens and strangers", async () => {
    const before = await snapshot();
    for (const { method, path } of operations()) {
      const url = fill(path, org.slice(6));
      for (const [who, c] of [
        ["session", outsider],
        ["token", foreignToken],
      ] as const)
        expect((await c.call(method, url, body(method, path))).status, `${who}: ${method} ${path}`).toBe(404);
      expect((await new Client().call(method, url, body(method, path))).status, `${method} ${path} signed out`).toBe(
        401,
      );
    }
    expect(await snapshot()).toEqual(before);
  });

  it("does not reach another organization's records through one's own", async () => {
    const before = await snapshot();
    const byId = operations().filter((o) => /\{(id|user)\}/.test(o.path));
    expect(byId.length).toBeGreaterThan(15);
    for (const { method, path } of byId)
      expect(
        (await outsider.call(method, fill(path, foreignOrg.slice(6)), body(method, path))).status,
        `${method} ${path}`,
      ).toBe(404);
    expect((await outsider.call("POST", `${foreignOrg}/scans`, { domainId: ids.domains })).status).toBe(404);
    expect(await outsider.ok("GET", `${foreignOrg}/search?q=${ROOT}`)).toEqual({
      assets: [],
      findings: [],
      domains: [],
    });
    expect(await snapshot()).toEqual(before);
  });
});

describe("roles", () => {
  it("enforces the documented minimum role everywhere", async () => {
    for (const { method, path, need } of operations())
      for (const role of ROLES.slice(0, ROLES.indexOf(need)))
        expect(
          (await (people[role] as Client).call(method, fill(path, org.slice(6)), body(method, path))).status,
          `${role}: ${method} ${path}`,
        ).toBe(403);
  });

  it("documents the roles we intend", () => {
    const need = Object.fromEntries(
      operations().map((o) => [`${o.method} ${o.path.replace("/api/v1/orgs/{org}", "")}`, o.need]),
    );
    expect(need).toMatchObject({
      "GET /findings": "viewer",
      "POST /scans": "analyst",
      "PATCH /findings/{id}": "analyst",
      "POST /domains": "admin",
      "POST /domains/{id}/verify": "admin",
      "PATCH /domains/{id}": "admin",
      "POST /tokens": "admin",
      "GET /channels": "admin",
      "GET /audit": "admin",
      "PATCH /members/{user}": "admin",
    });
  });

  it("keeps ownership with owners", async () => {
    const admin = people.admin as Client;
    const members = (await admin.ok("GET", `${org}/members`)).members;
    const id = (role: string) => members.find((m: Json) => m.role === role).id;
    expect((await admin.call("PATCH", `${org}/members/${id("admin")}`, { role: "owner" })).status).toBe(403);
    expect((await admin.call("DELETE", `${org}/members/${id("owner")}`)).status).toBe(403);
    expect((await admin.call("POST", `${org}/invites`, { email: "x@example.com", role: "owner" })).status).toBe(403);
    expect(
      (await (people.owner as Client).call("PATCH", `${org}/members/${id("owner")}`, { role: "admin" })).body.error
        .code,
    ).toBe("last_owner");
  });

  it("rejects requests from other origins", async () => {
    const c = new Client("", "https://evil.example");
    c.cookie = (people.owner as Client).cookie;
    expect((await c.call("POST", `${org}/scans`, { domainId: ids.domains })).body.error.code).toBe("bad_origin");
  });
});

describe("API tokens", () => {
  const issue = async (c: Client, role: string) =>
    new Client((await c.ok("POST", `${org}/tokens`, { name: `${role} token`, role })).token);

  it("act within their role but cannot extend their own reach", async () => {
    const t = await issue(people.admin as Client, "admin");
    expect((await t.ok("GET", "/token")).role).toBe("admin");
    expect((await t.call("GET", "/me")).status).toBe(404);
    await t.ok("PATCH", `${org}/domains/${ids.domains}`, { intervalHours: 24 });
    for (const [method, path, b] of [
      ["POST", "/tokens", { name: "more", role: "admin" }],
      ["POST", "/invites", { email: "x@example.com", role: "admin" }],
      ["PATCH", `/members/${ids.members}`, { role: "admin" }],
      ["DELETE", `/members/${ids.members}`, undefined],
    ] as const)
      expect((await t.call(method, `${org}${path}`, b)).status, `${method} ${path}`).toBe(403);
  });

  it("end with their creator's authority", async () => {
    const owner = people.owner as Client;
    const mia = await invite(owner, org, "mia@example.com", "admin");
    const id = (await owner.ok("GET", `${org}/members`)).members.find((m: Json) => m.email === "mia@example.com").id;
    const [high, low] = [await issue(mia, "admin"), await issue(mia, "viewer")];
    await owner.ok("PATCH", `${org}/members/${id}`, { role: "analyst" });
    expect((await high.call("GET", "/token")).status).toBe(401);
    expect((await low.call("GET", "/token")).status).toBe(200);
    await owner.ok("DELETE", `${org}/members/${id}`);
    expect((await low.call("GET", "/token")).status).toBe(401);
    expect((await mia.call("GET", `${org}/domains`)).status).toBe(404);
  });
});

describe("audit log", () => {
  const verify = () => (people.admin as Client).ok("GET", `${org}/audit/verify`);

  it("records who did what in an intact chain", async () => {
    const { items, total } = await (people.admin as Client).ok("GET", `${org}/audit?limit=500`);
    expect(items.length).toBe(total);
    expect(items.map((i: Json) => i.action)).toEqual(
      expect.arrayContaining([
        "organization.created",
        "domain.added",
        "domain.verified",
        "scan.requested",
        "member.invited",
        "token.created",
      ]),
    );
    expect(await verify()).toMatchObject({ ok: true, entries: total });
    expect(JSON.stringify(items)).not.toContain("secret-path"); // webhook URLs can carry credentials
  });

  it("stays intact when many people act at once", async () => {
    await Promise.all(
      Array.from({ length: 12 }, (_, i) =>
        (people.analyst as Client).ok("PATCH", `${org}/assets/${ids.assets}`, { notes: `note ${i}` }),
      ),
    );
    expect((await verify()).ok).toBe(true);
  });

  it("cannot be rewritten, and shows it when the protection is bypassed", async () => {
    for (const sql of ["update audit_log set actor = 'nobody'", "delete from audit_log", "truncate audit_log"])
      await expect(s.db.query(sql)).rejects.toThrow(/append-only/);
    await s.db.query("begin");
    await s.db.query("alter table audit_log disable trigger all");
    await s.db.query(
      `update audit_log set actor = 'someone.else@example.com' where org_id = '${org.slice(6)}' and seq = 3`,
    );
    await s.db.query("commit");
    expect(await verify()).toMatchObject({ ok: false, brokenAt: 3 });
    await s.db.query("alter table audit_log enable trigger all");
  });
});

describe("sign-in", () => {
  it("signs out for real", async () => {
    const c = new Client();
    await c.ok("POST", "/auth/login", { email: "Viewer@example.com", password: PASSWORD });
    const { cookie } = c;
    await c.ok("POST", "/auth/logout");
    c.cookie = cookie;
    expect((await c.call("GET", "/me")).status).toBe(401);
  });

  it("slows down guessing at one account, whatever address it comes from", async () => {
    await s.reconfigure({ AEGIS_TRUST_PROXY: "1" }); // the test plays the proxy, one client address per attempt
    let n = 0;
    const attempt = (email: string, password: string) =>
      fetch(`${API}/api/v1/auth/login`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-forwarded-for": `9.9.9.${++n}` },
        body: JSON.stringify({ email, password }),
      }).then((r) => r.status);
    const guesses = await Promise.all(
      Array.from({ length: 14 }, () => attempt("analyst@example.com", "not the password")),
    );
    expect(guesses.filter((x) => x === 401).length).toBe(10);
    expect(guesses.filter((x) => x === 429).length).toBe(4);
    expect(await attempt("analyst@example.com", PASSWORD)).toBe(429);
    expect(await attempt("viewer@example.com", PASSWORD)).toBe(200);
  });
});

describe("static files", () => {
  it("answers unknown API paths with JSON, not the web app", async () => {
    const r = await until("a response", () => fetch(`${API}/api/v1/nope`));
    expect(r.status).toBe(404);
    expect(await r.json()).toMatchObject({ error: { code: "not_found" } });
    expect(r.headers.get("content-security-policy")).toContain("default-src 'self'");
  });
});
