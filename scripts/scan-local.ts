// One command, no database, no account, no DNS setup:
//
//   pnpm scan-local
//
// It starts the lab, points a freshly built prober at it, applies the same
// rules the server applies, and prints what it found. Everything it touches
// is make-believe and on this machine.
//
// There is deliberately no way to aim this at a domain. Aegis scans a real
// domain only after its owner has proven the domain is theirs, and a
// one-command scanner for anybody's host is the thing that gate exists to
// prevent. To scan something of your own, run Aegis properly and verify it.

import { type ChildProcess, spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { Prober } from "../apps/server/src/prober";
import { vulnZone, zone } from "../lab/hosts";
import { DEFAULTS, ROOT, startLab } from "../lab/lab";
import {
  evaluateAll,
  generateGrantKeys,
  loadSigningKey,
  type ProbeResult,
  type Severity,
  tierOf,
} from "../packages/core/src/index";
import { buildProber } from "./build-prober";

const PROBER_PORT = 18090; // not the usual 8090, so a running dev stack is undisturbed
const CONCURRENCY = 6;

const color = process.stdout.isTTY && !process.env.NO_COLOR;
const paint = (c: number, s: string) => (color ? `\x1b[${c}m${s}\x1b[0m` : s);
const dim = (s: string) => paint(2, s);
const bold = (s: string) => paint(1, s);
const TONE: Record<Severity, number> = { critical: 31, high: 33, medium: 33, low: 36, info: 2 };

const lab = await startLab();
const keys = generateGrantKeys();
let child: ChildProcess | null = null;

async function shutdown(code: number) {
  child?.kill("SIGTERM");
  await lab.stop().catch(() => {});
  process.exit(code);
}
for (const s of ["SIGINT", "SIGTERM"] as const) process.once(s, () => void shutdown(130));

try {
  await lab.armVuln(true);

  const binary = buildProber();
  child = spawn(binary, [], {
    stdio: ["ignore", "ignore", "inherit"],
    env: {
      ...process.env,
      AEGIS_GRANT_PUBLIC_KEY: keys.publicKey,
      PROBER_HOST: "127.0.0.1",
      PROBER_PORT: String(PROBER_PORT),
      PROBER_RESOLVER: `127.0.0.1:${DEFAULTS.dnsPort}`,
      PROBER_ALLOW_CIDRS: "127.0.0.0/8",
      PROBER_PORT_MAP: `80:${DEFAULTS.httpPort},443:${DEFAULTS.httpsPort}`,
      PROBER_EXTRA_CA_FILE: lab.caFile,
      PROBER_MAX_RPS: "50",
      LOG_LEVEL: "error",
    },
  });

  const url = `http://127.0.0.1:${PROBER_PORT}`;
  for (let i = 0; ; i++) {
    try {
      if ((await fetch(`${url}/healthz`)).ok) break;
    } catch {
      if (i > 100) throw new Error("the prober did not start");
      await new Promise((r) => setTimeout(r, 100));
    }
  }

  // Every name the lab serves, which is what discovery would arrive at.
  const names = [...new Set([ROOT, ...[...zone().keys(), ...vulnZone().keys()]])]
    .filter((n) => n.endsWith(ROOT) && !n.startsWith("_"))
    .sort();

  console.log(`\nScanning ${bold(ROOT)} ${dim(`(${names.length} names, all make-believe and on this machine)`)}\n`);

  const now0 = new Date();
  const prober = new Prober(url, loadSigningKey(keys.privateKey));
  const domain = {
    id: randomUUID(),
    orgId: randomUUID(),
    root: ROOT,
    status: "verified" as const,
    challenge: "",
    method: "dns" as const,
    subdomains: true,
    exclude: [],
    maxRps: 50,
    paused: false,
    intervalHours: 24,
    lastProofAt: now0,
    firstMissingAt: null,
  };
  const grant = prober.scanGrant(domain, `scan-local-${Date.now()}`, names.length);

  const results = new Map<string, ProbeResult>();
  const queue = [...names];
  await Promise.all(
    Array.from({ length: CONCURRENCY }, async () => {
      for (let n = queue.shift(); n; n = queue.shift()) {
        try {
          results.set(n, await prober.probe(grant, n, AbortSignal.timeout(120_000)));
          process.stdout.write(dim("."));
        } catch (e) {
          process.stdout.write(paint(31, "x"));
          if (process.env.DEBUG) console.error(`\n${n}: ${e}`);
        }
      }
    }),
  );
  console.log("\n");

  const now = new Date();
  const found: { tier: string; severity: Severity; host: string; title: string; detail: string }[] = [];
  for (const [hostname, result] of results)
    for (const { rule, verdict } of evaluateAll({ result, isRoot: hostname === ROOT, subdomains: true, now }))
      if (verdict.state === "fail")
        found.push({
          tier: tierOf(rule.id, verdict.draft.severity),
          severity: verdict.draft.severity,
          host: hostname,
          title: verdict.draft.title,
          detail: verdict.draft.evidence[0]
            ? `${verdict.draft.evidence[0].label}: ${verdict.draft.evidence[0].value}`
            : "",
        });

  const TIERS = [
    ["urgent", "Urgent", "An attacker would reach these first."],
    ["high", "High", "Worth fixing this week."],
    ["later", "Later", "Hygiene, in its own time."],
  ] as const;

  for (const [tier, label, why] of TIERS) {
    const rows = found.filter((f) => f.tier === tier);
    if (!rows.length) continue;
    console.log(`${bold(`${label} (${rows.length})`)}  ${dim(why)}`);
    for (const r of rows.slice(0, tier === "later" ? 8 : 100)) {
      console.log(`  ${paint(TONE[r.severity], r.severity.padEnd(8))} ${r.title}`);
      console.log(`  ${" ".repeat(8)} ${dim(`${r.host}${r.detail ? ` — ${r.detail}` : ""}`)}`);
    }
    if (tier === "later" && rows.length > 8) console.log(dim(`  ${" ".repeat(8)} and ${rows.length - 8} more`));
    console.log();
  }

  // Lab web hosts share 127.0.0.1 with whatever else this machine runs, so a
  // port check can meet a real service of yours. Say so rather than let it
  // read as a finding about the lab.
  const strayPorts = found.filter((f) => f.title.includes("port exposed") && !f.host.startsWith("cache."));
  if (strayPorts.length)
    console.log(
      dim(
        `Note: ${strayPorts.length} port findings are services running on this machine. The lab\n` +
          "shares 127.0.0.1 with them; the Docker demo gives each part its own address.\n",
      ),
    );

  console.log(
    `${bold(`${found.length} findings`)} across ${results.size} hosts.\n` +
      dim(
        "This was the built-in lab. To watch a domain of your own, run Aegis and prove you\n" +
          "own it: docker compose -f compose.yaml -f compose.ghcr.yaml up -d\n",
      ),
  );
  await shutdown(0); // a tour, not a gate: findings here are the point, not a failure
} catch (e) {
  console.error(`\n${e instanceof Error ? e.message : e}`);
  await shutdown(1);
}
