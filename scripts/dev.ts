import { type ChildProcess, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { existsSync, writeFileSync } from "node:fs";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";
import { DEFAULTS, STATE_DIR } from "../lab/lab";
import { generateGrantKeys } from "../packages/core/src/grant";
import { buildProber } from "./build-prober";

const root = fileURLToPath(new URL("..", import.meta.url));
const server = `${root}apps/server`;
const withLab = process.argv.includes("--lab");
const PORTS = { api: 8080, prober: 8090, web: 5173 };

if (!existsSync(`${root}.env`)) {
  const k = generateGrantKeys();
  writeFileSync(
    `${root}.env`,
    `DATABASE_URL=postgres://aegis:aegis@127.0.0.1:5432/aegis
AEGIS_GRANT_PRIVATE_KEY=${k.privateKey}
AEGIS_GRANT_PUBLIC_KEY=${k.publicKey}
AEGIS_SECRET_KEY=${randomBytes(32).toString("base64")}
`,
    { mode: 0o600, flag: "wx" },
  );
  console.log("created .env with new keys");
}
process.loadEnvFile(`${root}.env`);
// An .env made for Docker has no DATABASE_URL, because compose supplies it.
process.env.DATABASE_URL ||= "postgres://aegis:aegis@127.0.0.1:5432/aegis";

const env: NodeJS.ProcessEnv = {
  ...process.env,
  FORCE_COLOR: "1",
  HOST: "127.0.0.1",
  PORT: String(PORTS.api),
  PROBER_HOST: "127.0.0.1",
  PROBER_PORT: String(PORTS.prober),
  AEGIS_PROBER_URL: `http://127.0.0.1:${PORTS.prober}`,
  // The browser talks to Vite, so this is the origin the API must expect.
  AEGIS_PUBLIC_URL: `http://localhost:${PORTS.web}`,
  LOG_LEVEL: process.env.LOG_LEVEL ?? "warn",
};
if (withLab)
  Object.assign(env, {
    PROBER_RESOLVER: `127.0.0.1:${DEFAULTS.dnsPort}`,
    PROBER_ALLOW_CIDRS: "127.0.0.0/8",
    PROBER_PORT_MAP: `80:${DEFAULTS.httpPort},443:${DEFAULTS.httpsPort}`,
    PROBER_EXTRA_CA_FILE: `${STATE_DIR}/ca.pem`,
    AEGIS_CT_URL: `http://127.0.0.1:${DEFAULTS.controlPort}`,
    AEGIS_WEBHOOK_ALLOW_CIDRS: "127.0.0.0/8",
  });

const COLORS = [36, 33, 35, 32, 34];
const running = new Map<string, ChildProcess>();
let stopping = false;

/** Each child leads its own process group, so stopping reaches watchers' children and Ctrl-C arrives only here. */
function start(name: string, cmd: string, args: string[], cwd = root) {
  const tag = `\x1b[${COLORS[running.size % COLORS.length]}m${name.padEnd(7)}\x1b[0m`;
  const p = spawn(cmd, args, { cwd, env, detached: true, stdio: ["ignore", "pipe", "pipe"] });
  running.set(name, p);
  for (const s of [p.stdout, p.stderr]) createInterface({ input: s }).on("line", (l) => console.log(`${tag} ${l}`));
  p.on("error", (e) => {
    console.error(`${tag} ${e.message}`);
    void stop(1);
  });
  p.on("exit", (code) => {
    running.delete(name);
    if (stopping) return;
    console.error(`${tag} exited with code ${code}`);
    void stop(1);
  });
}

const signal = (p: ChildProcess, s: NodeJS.Signals) => {
  try {
    if (p.pid) process.kill(-p.pid, s);
  } catch {
    // already gone
  }
};

async function stop(code: number) {
  if (stopping) return;
  stopping = true;
  const until = Date.now() + 10_000;
  for (const p of running.values()) signal(p, "SIGTERM");
  while (running.size && Date.now() < until) await new Promise((r) => setTimeout(r, 50));
  for (const p of running.values()) signal(p, "SIGKILL");
  process.exit(code);
}
for (const s of ["SIGINT", "SIGTERM", "SIGHUP"] as const) process.on(s, () => void stop(0));

async function ready(what: string, check: () => Promise<unknown>) {
  for (const until = Date.now() + 30_000; ; await new Promise((r) => setTimeout(r, 200)))
    try {
      return await check();
    } catch {
      if (stopping) return;
      if (Date.now() > until) throw new Error(`${what} did not become ready`);
    }
}
const healthy = async (url: string) => {
  if (!(await fetch(url)).ok) throw new Error("not ready");
};

const tsx = `${root}node_modules/.bin/tsx`;
const once = (cmd: string, args: string[], cwd: string) =>
  new Promise<void>((ok, no) =>
    spawn(cmd, args, { cwd, env, stdio: "inherit" })
      .on("error", no)
      .on("exit", (c) => (c ? no(new Error(`${args.at(-1)} failed`)) : ok())),
  );

try {
  const prober = buildProber();
  await once(tsx, ["src/migrate.ts"], server).catch(() => {
    throw new Error(
      `Migration failed. Is PostgreSQL running at ${process.env.DATABASE_URL?.replace(/\/\/.*@/, "//")}?`,
    );
  });
  if (withLab) {
    start("lab", tsx, ["lab/main.ts"]);
    await ready("The lab", () => healthy(`http://127.0.0.1:${DEFAULTS.controlPort}/state`)); // the prober reads its CA at startup
  }
  start("prober", prober, []);
  start("api", tsx, ["watch", "--clear-screen=false", "src/api.ts"], server);
  await ready("The API", () => healthy(`http://127.0.0.1:${PORTS.api}/healthz`));
  start("worker", tsx, ["watch", "--clear-screen=false", "src/worker.ts"], server);
  if (existsSync(`${root}apps/web/package.json`))
    start("web", "pnpm", ["exec", "vite", "--port", String(PORTS.web), "--strictPort"], `${root}apps/web`);
  else console.log("apps/web has no package.json yet, so the web app was not started");
  if (!stopping) console.log(`\nAegis is running. Open ${env.AEGIS_PUBLIC_URL}\n`);
} catch (e) {
  console.error(e instanceof Error ? e.message : e);
  await stop(1);
}
