import { mkdtemp, readFile, rm, stat, writeFile } from "node:fs/promises";
import { createServer, type IncomingMessage, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { run } from "./cli";
import { configPath, isCleartext, normalizeUrl } from "./config";
import { clean, table, toJson } from "./output";

const ORG = "6f3f8d0e-7f0b-4c55-9a3c-0d8a3a0f1c11";
const TOKEN = "aegis_test-token";

type Reply = { status?: number; headers?: Record<string, string>; body?: unknown };
type Seen = { method: string; path: string; query: URLSearchParams; body: any; auth: string | undefined };

let dir: string;
let server: Server;
let url: string;
let seen: Seen[];
let routes: Record<string, Reply | ((s: Seen) => Reply)>;

async function readBody(req: IncomingMessage) {
  let s = "";
  for await (const c of req) s += c;
  return s ? JSON.parse(s) : undefined;
}

beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), "aegis-cli-"));
  seen = [];
  routes = { "GET /token": { body: { role: "analyst", organization: { id: ORG, name: "Example" } } } };
  server = createServer(async (req, res) => {
    const u = new URL(req.url ?? "/", "http://x");
    const path = u.pathname.replace("/api/v1", "").replace(`/orgs/${ORG}`, "");
    const s: Seen = {
      method: req.method ?? "",
      path,
      query: u.searchParams,
      body: await readBody(req),
      auth: req.headers.authorization,
    };
    seen.push(s);
    const route = routes[`${s.method} ${path}`];
    const r: Reply =
      s.auth !== `Bearer ${TOKEN}`
        ? {
            status: 401,
            body: { error: { code: "invalid_token", message: "The API token is invalid, expired or revoked." } },
          }
        : typeof route === "function"
          ? route(s)
          : (route ?? {
              status: 404,
              body: { error: { code: "not_found", message: "There is nothing at this address." } },
            });
    res.writeHead(r.status ?? 200, { "content-type": "application/json", ...r.headers });
    res.end(typeof r.body === "string" ? r.body : JSON.stringify(r.body));
  });
  await new Promise<void>((ok) => server.listen(0, "127.0.0.1", ok));
  url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

afterEach(async () => {
  server.closeAllConnections();
  await new Promise((ok) => server.close(ok));
  await rm(dir, { recursive: true, force: true });
});

async function cli(args: string[], opts: { env?: Record<string, string>; stdin?: string; answers?: string[] } = {}) {
  let out = "";
  let err = "";
  const answers = [...(opts.answers ?? [])];
  const asked: { question: string; hidden: boolean }[] = [];
  const code = await run(args, {
    env: { XDG_CONFIG_HOME: dir, ...(opts.env ?? { AEGIS_URL: url, AEGIS_TOKEN: TOKEN }) },
    out: (s) => (out += s),
    err: (s) => (err += s),
    interactive: opts.answers !== undefined,
    ask: async (question, o) => {
      asked.push({ question, hidden: o?.hidden ?? false });
      return answers.shift() ?? "";
    },
    readStdin: async () => opts.stdin ?? "",
    pollMs: 1,
  });
  return { code, out, err, asked };
}

const domain = { id: "d1", root: "example.com", status: "verified", subdomains: true, paused: false, assets: 3 };
const finding = (over = {}) => ({
  id: "f1",
  risk: 65,
  severity: "high",
  status: "open",
  hostname: "www.example.com",
  title: "Certificate expired today",
  ...over,
});

describe("login", () => {
  it("stores a working token with owner-only permissions", async () => {
    const r = await cli(["login", "--url", `${url}/`], { env: {}, stdin: TOKEN });
    expect(r.code).toBe(0);
    expect(r.out + r.err).not.toContain(TOKEN);
    const path = configPath({ XDG_CONFIG_HOME: dir });
    expect((await stat(path)).mode & 0o777).toBe(0o600);
    expect(JSON.parse(await readFile(path, "utf8"))).toEqual({ url, token: TOKEN });
    expect((await cli(["whoami"], { env: {} })).out).toContain("Example");
  });

  it("asks for the token without echoing it", async () => {
    const r = await cli(["login"], { env: {}, answers: [url, TOKEN] });
    expect(r.code).toBe(0);
    expect(r.asked.map((a) => a.hidden)).toEqual([false, true]);
  });

  it("stores nothing when the server rejects the token", async () => {
    expect((await cli(["login", "--url", url], { env: {}, stdin: "wrong" })).code).toBe(1);
    await expect(stat(configPath({ XDG_CONFIG_HOME: dir }))).rejects.toThrow();
  });

  it("has no way to pass a token as an argument", async () => {
    expect((await cli(["login", "--url", url, "--token", TOKEN], { env: {} })).code).toBe(1);
    expect(seen).toEqual([]);
  });
});

describe("credentials", () => {
  it("never sends a stored token to a different server", async () => {
    await cli(["login", "--url", "http://127.0.0.1:1"], { env: {}, stdin: TOKEN });
    await cli(["login", "--url", url], { env: {}, stdin: TOKEN });
    seen.length = 0;
    const r = await cli(["whoami"], { env: { AEGIS_URL: url.replace("127.0.0.1", "localhost") } });
    expect(r.code).toBe(1);
    expect(r.err).toContain("belongs to");
    expect(seen).toEqual([]);
  });

  it("does not follow redirects", async () => {
    routes["GET /token"] = { status: 302, headers: { location: `${url}/elsewhere` }, body: "" };
    const r = await cli(["whoami"]);
    expect(r.code).toBe(1);
    expect(seen).toHaveLength(1);
  });

  it("validates server URLs", () => {
    expect(normalizeUrl("https://a.example/aegis/?x=1")).toBe("https://a.example/aegis");
    expect(() => normalizeUrl("a.example")).toThrow();
    expect(() => normalizeUrl("ftp://a.example")).toThrow();
    expect(() => normalizeUrl("https://u:p@a.example")).toThrow();
    expect(isCleartext("http://aegis.example.com")).toBe(true);
    expect(isCleartext("http://127.0.0.1.example.com")).toBe(true);
    expect(isCleartext("http://localhost:8080")).toBe(false);
    expect(isCleartext("http://[::1]:8080")).toBe(false);
  });
});

describe("findings gate", () => {
  it("exits 2 on a match even when the filters hide it", async () => {
    routes["GET /findings"] = (s) =>
      s.query.get("severity") === "critical,high"
        ? { body: { total: 1, items: [finding()] } }
        : { body: { total: 0, items: [] } };
    const r = await cli(["findings", "list", "--severity", "low", "--fail-on", "high", "--json"]);
    expect(r.code).toBe(2);
    expect(JSON.parse(r.out)).toMatchObject({ total: 0, gate: { failOn: "high", matched: 1 } });
  });

  it("exits 0 without a match and 1 on an error", async () => {
    routes["GET /findings"] = { body: { total: 0, items: [] } };
    expect((await cli(["findings", "list", "--fail-on", "low"])).code).toBe(0);
    routes["GET /findings"] = { status: 500, body: { error: { code: "internal", message: "Something went wrong." } } };
    expect((await cli(["findings", "list", "--fail-on", "low"])).code).toBe(1);
    expect((await cli(["findings", "list", "--fail-on", "severe"])).code).toBe(1);
  });

  it("limits the gate to one domain", async () => {
    routes["GET /domains"] = { body: [domain] };
    routes["GET /findings"] = { body: { total: 0, items: [] } };
    await cli(["findings", "list", "--domain", "Example.com", "--fail-on", "high"]);
    expect(seen.filter((s) => s.path === "/findings").map((s) => s.query.get("domainId"))).toEqual(["d1", "d1"]);
    expect((await cli(["findings", "list", "--domain", "other.com", "--fail-on", "high"])).code).toBe(1);
  });
});

it("pages until everything has been read", async () => {
  const all = Array.from({ length: 450 }, (_, i) => ({
    id: i,
    at: "2026-01-02T03:04:05.678Z",
    proto: "dns",
    host: "example.com",
    detail: "A",
    outcome: "NOERROR",
    ms: 1,
  }));
  routes["GET /scans/s1/receipts"] = (s) => {
    const o = Number(s.query.get("offset"));
    return { body: { total: all.length, items: all.slice(o, o + Number(s.query.get("limit"))) } };
  };
  expect(JSON.parse((await cli(["scans", "receipts", "s1", "--all", "--json"])).out).items).toHaveLength(450);
  expect((await cli(["scans", "receipts", "s1", "--limit", "250"])).out).toContain("250 of 450 shown");
});

describe("scan start --wait", () => {
  const start = (statuses: (string | number)[]) => {
    routes["GET /domains"] = { body: [domain] };
    routes["POST /scans"] = { body: { id: "s1" } };
    routes["GET /scans/s1"] = () => {
      const s = statuses.length > 1 ? statuses.shift() : statuses[0];
      return typeof s === "number"
        ? { status: s, body: {} }
        : { body: { id: "s1", status: s, stats: { probed: 2, requests: 20, warnings: [] }, error: null } };
    };
    return cli(["scan", "start", "example.com", "--wait"]);
  };
  it("waits through a brief outage and succeeds on completion", async () => {
    const r = await start(["queued", 503, "running", "completed"]);
    expect(r.code).toBe(0);
    expect(r.out).toContain("completed");
    expect(seen.find((s) => s.path === "/scans")?.body).toEqual({ domainId: "d1" });
  });
  it("exits 1 when the scan fails", async () => expect((await start(["running", "failed"])).code).toBe(1));
});

it("exits 1 when ownership is not verified", async () => {
  routes["GET /domains"] = { body: [domain] };
  routes["POST /domains/d1/verify"] = { body: { verified: false, detail: "No TXT record found." } };
  const r = await cli(["domains", "verify", "example.com"]);
  expect(r.code).toBe(1);
  expect(r.out).toContain("No TXT record found.");
});

it("prints the ownership challenge after adding a domain", async () => {
  routes["POST /domains"] = { body: { id: "d2", root: "example.org" } };
  routes["GET /domains/d2"] = {
    body: {
      id: "d2",
      root: "example.org",
      status: "pending",
      verification: {
        dns: { name: "_aegis-challenge.example.org", type: "TXT", value: "aegis-verify=x" },
        http: { url: "https://example.org/v.txt", content: "aegis-verify=x" },
      },
    },
  };
  expect((await cli(["domains", "add", "example.org"])).out).toContain(
    "_aegis-challenge.example.org  TXT  aegis-verify=x",
  );
});

it("shows a finding with a sum that adds up", async () => {
  routes["GET /findings/f1"] = {
    body: {
      ...finding({ risk: 73 }),
      evidence: [{ label: "Issuer", value: "Test CA" }],
      riskSteps: [
        { label: "High severity", delta: 65 },
        { label: "High-criticality asset", delta: 8 },
      ],
      events: [],
      rule: { rationale: "Why.", fix: "Fix.", reproduce: "openssl", references: [] },
    },
  };
  const { out } = await cli(["findings", "show", "f1"]);
  expect(out).toMatch(/High severity\s+\+65\n\s+High-criticality asset\s+\+8\n\s+Total\s+73/);
});

it("does not overwrite a downloaded report", async () => {
  routes["GET /reports/r1/html"] = { body: "<!doctype html>" };
  const file = join(dir, "r.html");
  await writeFile(file, "mine");
  expect((await cli(["report", "download", "r1", "-o", file])).code).toBe(1);
  expect(await readFile(file, "utf8")).toBe("mine");
  expect((await cli(["report", "download", "r1", "-o", file, "--force"])).code).toBe(0);
  expect((await cli(["report", "download", "r1", "-o", "-"])).out).toBe("<!doctype html>");
});

it("fails when the audit chain is broken", async () => {
  routes["GET /audit/verify"] = { body: { ok: false, entries: 4, brokenAt: 5 } };
  const r = await cli(["audit", "verify"]);
  expect(r.code).toBe(1);
  expect(r.out).toContain("broken at entry 5");
});

describe("output", () => {
  const hostile = "a\u001b[31mb\u009b2J\u0007\u202egpj\nc";
  it("removes terminal control characters from server strings", async () => {
    expect(clean(hostile)).toBe("a[31mb2Jgpj c");
    routes["GET /findings"] = { body: { total: 1, items: [finding({ title: hostile })] } };
    const r = await cli(["findings", "list"]);
    expect(r.out).toContain("a[31mb2Jgpj c");
    expect(r.out.replace(/\n/g, "")).not.toMatch(/\p{Cc}/u);
    routes["GET /findings"] = { status: 400, body: { error: { code: "x", message: hostile } } };
    expect((await cli(["findings", "list"])).err).not.toContain("\u001b");
  });
  it("escapes them in JSON without losing data", () => {
    expect(toJson({ hostile })).not.toMatch(/\p{Cc}(?<!\n)|\u202e/u);
    expect(JSON.parse(toJson({ hostile })).hostile).toBe(hostile);
  });
  it("aligns columns", () =>
    expect(
      table(
        ["A", "B"],
        [
          ["long", 1],
          ["x", 0],
        ],
        "",
      ),
    ).toBe("A     B\nlong  1\nx     0"));
});
