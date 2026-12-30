import { type ChildProcess, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { createRequire } from "node:module";
import { fileURLToPath, pathToFileURL } from "node:url";
import { type Hit, ROOT, startLab } from "../lab/lab";
import { generateGrantKeys } from "../packages/core/src/grant";
import { buildProber } from "../scripts/build-prober";

const root = fileURLToPath(new URL("..", import.meta.url));
const server = createRequire(`${root}apps/server/package.json`);
const pg = server("pg");
const { PgBoss } = (await import(pathToFileURL(server.resolve("pg-boss")).href)) as { PgBoss: new (o: object) => Jobs };
interface Jobs {
  on(e: "error", f: () => void): void;
  start(): Promise<unknown>;
  stop(o: object): Promise<void>;
  send(q: string, data: object): Promise<unknown>;
}
const tsx = pathToFileURL(createRequire(import.meta.url).resolve("tsx")).href;

/** Any database on the server to test against. The role needs CREATEDB: each suite makes and drops its own. */
const ADMIN_URL = process.env.TEST_DATABASE_URL ?? "postgres://aegis:aegis@127.0.0.1:5432/aegis";
const BASE = Number(process.env.TEST_PORT_BASE ?? 23000);
const PORTS = {
  dns: BASE + 53,
  api: BASE + 80,
  http: BASE + 81,
  prober: BASE + 90,
  control: BASE + 99,
  https: BASE + 443,
  smtp: BASE + 25,
};
export const API = `http://127.0.0.1:${PORTS.api}`;
export const CONTROL = `http://127.0.0.1:${PORTS.control}`;
export const SMTP_PORT = PORTS.smtp;
/** Deliberately not the API's own address, so the Origin check is exercised. */
export const ORIGIN = "http://localhost:5173";

export { ROOT };
export type Json = any;
export const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

export async function until<T>(
  what: string,
  f: () => Promise<T | null | undefined | false> | T | null | undefined | false,
  timeout = 60_000,
): Promise<T> {
  for (const end = Date.now() + timeout; ; await sleep(200)) {
    const v = await f();
    if (v) return v;
    if (Date.now() > end) throw new Error(`timed out waiting for ${what}`);
  }
}

/** A browser session, or an API token when `token` is set. */
export class Client {
  cookie = "";
  constructor(
    readonly token = "",
    public origin = ORIGIN,
  ) {}

  async raw(method: string, path: string, body?: unknown) {
    const headers: Record<string, string> = this.token
      ? { authorization: `Bearer ${this.token}` }
      : { cookie: this.cookie, origin: this.origin };
    if (body !== undefined) headers["content-type"] = "application/json";
    const res = await fetch(`${API}${path}`, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const set = res.headers.getSetCookie().find((c) => c.startsWith("aegis_session="));
    if (set) this.cookie = set.split(";")[0] as string;
    return res;
  }
  async call(method: string, path: string, body?: unknown): Promise<{ status: number; body: Json }> {
    const res = await this.raw(method, `/api/v1${path}`, body);
    const text = await res.text();
    return {
      status: res.status,
      body: text && res.headers.get("content-type")?.includes("json") ? JSON.parse(text) : text,
    };
  }
  /** Like call, but anything other than success is a test failure. */
  async ok(method: string, path: string, body?: unknown): Promise<Json> {
    const r = await this.call(method, path, body);
    if (r.status >= 300) throw new Error(`${method} ${path} answered ${r.status}: ${JSON.stringify(r.body)}`);
    return r.body;
  }
}

export async function startStack(extra: Record<string, string> = {}) {
  const prober = buildProber();
  const lab = await startLab({
    dnsPort: PORTS.dns,
    httpPort: PORTS.http,
    httpsPort: PORTS.https,
    controlPort: PORTS.control,
    stateDir: `${root}lab/.state/test`,
  }); // first, so that a port clash leaves nothing behind
  const database = `aegis_test_${randomBytes(5).toString("hex")}`;
  const admin = new pg.Client({ connectionString: ADMIN_URL });
  await admin.connect();
  await admin.query(`create database ${database}`);
  const url = new URL(ADMIN_URL);
  url.pathname = `/${database}`;

  const keys = generateGrantKeys();
  let env: Record<string, string> = {
    DATABASE_URL: url.href,
    AEGIS_GRANT_PRIVATE_KEY: keys.privateKey,
    AEGIS_GRANT_PUBLIC_KEY: keys.publicKey,
    AEGIS_SECRET_KEY: randomBytes(32).toString("base64"),
    AEGIS_PUBLIC_URL: ORIGIN,
    AEGIS_PROBER_URL: `http://127.0.0.1:${PORTS.prober}`,
    HOST: "127.0.0.1",
    PORT: String(PORTS.api),
    LOG_LEVEL: "warn",
    AEGIS_CT_URL: CONTROL,
    PROBER_HOST: "127.0.0.1",
    PROBER_PORT: String(PORTS.prober),
    PROBER_RESOLVER: `127.0.0.1:${PORTS.dns}`,
    PROBER_ALLOW_CIDRS: "127.0.0.0/8",
    PROBER_PORT_MAP: `80:${PORTS.http},443:${PORTS.https}`,
    PROBER_EXTRA_CA_FILE: lab.caFile,
    ...extra,
  };

  const procs = new Map<string, ChildProcess>();
  const output: string[] = [];
  const start = (name: string, cmd: string, args: string[]) => {
    const { PATH = "", HOME = "" } = process.env; // nothing else, so the developer's settings cannot leak in
    const p = spawn(cmd, args, {
      cwd: `${root}apps/server`,
      env: { PATH, HOME, ...env },
      stdio: ["ignore", "pipe", "pipe"],
    });
    procs.set(name, p);
    for (const s of [p.stdout, p.stderr])
      s.on("data", (d) => {
        output.push(`${name}: ${d}`);
        if (process.env.TEST_VERBOSE) process.stderr.write(`${name}: ${d}`);
      });
  };
  const kill = async (name: string) => {
    const p = procs.get(name);
    procs.delete(name);
    if (!p || p.exitCode !== null) return;
    const gone = new Promise((r) => p.once("exit", r));
    p.kill("SIGTERM");
    const force = setTimeout(() => p.kill("SIGKILL"), 25_000);
    await gone;
    clearTimeout(force);
  };
  const answers = (name: string, address: string) =>
    until(name, () => {
      if (typeof procs.get(name)?.exitCode === "number") throw new Error(`${name} stopped:\n${output.join("")}`);
      return fetch(`${address}/healthz`).then(
        (r) => r.ok,
        () => false,
      );
    });
  const startServer = async () => {
    start("api", process.execPath, ["--import", tsx, "src/api.ts"]);
    await answers("api", API);
    start("worker", process.execPath, ["--import", tsx, "src/worker.ts"]);
    await until("the worker", () => output.some((l) => l.includes("worker ready")));
  };
  const db = new pg.Client({ connectionString: url.href });
  const jobs = new PgBoss({ connectionString: url.href, supervise: false, schedule: false, max: 1 });
  jobs.on("error", () => {});

  const stop = async () => {
    await jobs.stop({ graceful: false }).catch(() => {});
    await db.end().catch(() => {});
    await Promise.all([...procs.keys()].map(kill));
    await lab.stop();
    await admin.query(`drop database if exists ${database} with (force)`);
    await admin.end();
  };
  try {
    start("prober", prober, []);
    await answers("prober", env.AEGIS_PROBER_URL as string);
    await startServer();
    await db.connect();
    await jobs.start();
  } catch (e) {
    await stop();
    throw e;
  }

  return {
    lab,
    stop,
    output,
    db: db as { query(sql: string, params?: unknown[]): Promise<{ rows: Json[]; rowCount: number }> },
    /** Restarts the API and worker with different settings. */
    async reconfigure(next: Record<string, string>) {
      env = { ...env, ...next };
      await Promise.all([kill("api"), kill("worker")]);
      output.length = 0;
      await startServer();
    },
    /** Asks the real worker to run its once-a-minute duties now. */
    tick: () => jobs.send("tick", {}),
  };
}
export type Stack = Awaited<ReturnType<typeof startStack>>;

export const PASSWORD = "correct horse battery staple";

export async function setup(organization = "Lab & Sons <b>") {
  const owner = new Client();
  await owner.ok("POST", "/auth/setup", {
    email: "Owner@Example.com",
    password: PASSWORD,
    name: "Olivia Owner",
    organization,
  });
  const id = (await owner.ok("GET", "/me")).organizations[0].id as string;
  return { owner, org: `/orgs/${id}` };
}

export async function invite(owner: Client, org: string, email: string, role: string) {
  const { url } = await owner.ok("POST", `${org}/invites`, { email, role });
  const c = new Client();
  await c.ok("POST", `/invites/${url.split("/").at(-1)}`, { name: email.split("@")[0], password: PASSWORD });
  return c;
}

/** Adds the lab domain and proves ownership the way a person would. */
export async function addVerified(s: Stack, c: Client, org: string): Promise<string> {
  const { id } = await c.ok("POST", `${org}/domains`, { domain: ROOT });
  s.lab.publishOwnership((await c.ok("GET", `${org}/domains/${id}`)).verification.dns.value);
  await c.ok("PATCH", `${org}/domains/${id}`, { maxRps: 10 });
  const v = await c.ok("POST", `${org}/domains/${id}/verify`, { method: "dns" });
  if (!v.verified) throw new Error(v.detail);
  return id;
}

export const finished = (c: Client, org: string, id: string, timeout = 120_000): Promise<Json> =>
  until(
    `scan ${id}`,
    async () => {
      const s = await c.ok("GET", `${org}/scans/${id}`);
      return s.finishedAt && !["queued", "running"].includes(s.status) && s;
    },
    timeout,
  );

export async function scan(c: Client, org: string, domainId: string, expected = "completed"): Promise<Json> {
  const { id } = await c.ok("POST", `${org}/scans`, { domainId });
  const s = await finished(c, org, id);
  if (s.status !== expected) throw new Error(`the scan ended as ${s.status}: ${s.error}`);
  const { total } = await c.ok("GET", `${org}/scans/${id}/receipts?limit=1`);
  if (total !== s.stats.requests)
    throw new Error(`the scan claims ${s.stats.requests} requests but has ${total} receipts`);
  return s;
}

export async function all(c: Client, path: string): Promise<Json[]> {
  const out: Json[] = [];
  for (;;) {
    const page = await c.ok("GET", `${path}${path.includes("?") ? "&" : "?"}limit=200&offset=${out.length}`);
    out.push(...page.items);
    if (page.items.length === 0 || out.length >= page.total) return out;
  }
}

const tally = (xs: string[]) => {
  const n: Record<string, number> = {};
  for (const x of xs.sort()) n[x] = (n[x] ?? 0) + 1;
  return n;
};

/** The same traffic, counted once from Aegis's receipts and once from the lab's own log. */
export function compare(receipts: Json[], hits: Hit[]) {
  const claimed = tally(
    receipts.flatMap((r) => {
      if (r.proto === "dns") return [`dns ${r.host} ${r.detail}`];
      if (r.outcome === "refused") return []; // nothing was listening, so the lab cannot have seen it
      const connection = `connection ${r.port} ${r.host}`;
      return r.proto === "tls" ? [connection] : [connection, `${r.proto} ${r.host} ${r.detail}`];
    }),
  );
  const received = tally(
    hits.flatMap((h) => {
      if (h.kind === "dns") return [`dns ${h.name} ${h.type}${h.transport === "tcp" ? " over TCP" : ""}`];
      if (h.kind === "tcp") return h.port === "https" ? [`connection 443 ${h.host}`] : [];
      // A plain connection carries no name until its request arrives.
      return [
        `${h.scheme} ${h.host} ${h.method} ${h.path}`,
        ...(h.scheme === "http" ? [`connection 80 ${h.host}`] : []),
      ];
    }),
  );
  return {
    claimed,
    received,
    unaccounted: Object.keys(received).filter((k) => (received[k] ?? 0) > (claimed[k] ?? 0)),
  };
}
