import { randomBytes } from "node:crypto";
import { type Baseline, type DnsResult, type ProbeResult, type Receipt, type Scope, diff, facts, inScope } from "@aegis/core";
import { SYSTEM, audit } from "./audit";
import type { App } from "./context";
import type { Sql } from "./db";
import { COMMON_LABELS, certificateTransparency } from "./discovery";
import { reconcile, recordPosture } from "./findings";
import { notifyLapse, notifyScan } from "./notify";
import type { DomainRow } from "./prober";

export class ScanConflict extends Error {}

export async function requestScan(app: App, sql: Sql, d: DomainRow, trigger: "manual" | "scheduled" | "api", by: string) {
  const row = await sql.one<{ id: string }>(
    `insert into scans (org_id, domain_id, trigger, requested_by) values ($1,$2,$3,$4)
     on conflict (domain_id) where status in ('queued','running') do nothing returning id`,
    [d.orgId, d.id, trigger, by],
  );
  if (!row) throw new ScanConflict(`A scan of ${d.root} is already in progress.`);
  await sql.run("update domains set next_scan_at = now() + make_interval(hours => interval_hours) where id = $1", [d.id]);
  return row.id;
}

export const enqueueScan = (app: App, id: string) => app.jobs.send("scan", { id }, { retryLimit: 0, expireInSeconds: 6 * 3600 });

/**
 * Confirms the ownership challenge is still published. A definite "missing"
 * gets a grace period, because DNS edits happen; after it, scanning stops.
 */
export async function recheckOwnership(app: App, d: DomainRow, scanId: string) {
  const method = d.method as "dns" | "http";
  const r = await app.prober.verify(d, method, scanId);
  if (r.outcome === "found") {
    await app.db.run("update domains set last_proof_at = now(), last_check_at = now(), last_check_detail = $2 where id = $1", [d.id, r.detail]);
    return { ok: true, receipts: r.receipts, warning: null };
  }
  const lapsed = Date.now() - (d.lastProofAt?.getTime() ?? 0) > app.config.AEGIS_PROOF_GRACE_HOURS * 3_600_000;
  await app.db.tx(async (sql) => {
    await sql.run("update domains set last_check_at = now(), last_check_detail = $2, status = case when $3 then 'lapsed'::domain_status else status end where id = $1", [d.id, r.detail, lapsed]);
    if (lapsed) await audit(sql, d.orgId, SYSTEM, "domain.lapsed", d.root, { reason: r.detail });
  });
  if (lapsed) await notifyLapse(app, d, r.detail);
  return { ok: !lapsed, receipts: r.receipts, warning: `Ownership could not be confirmed: ${r.detail}` };
}

class Cancelled extends Error {}

interface Stats {
  candidates: number;
  probed: number;
  total: number;
  newAssets: number;
  changes: number;
  requests: number;
  truncated: number;
  wildcard: boolean;
  sources: Record<string, { status: string; detail: string }>;
  warnings: string[];
}

const loadDomain = (sql: Sql, id: string) =>
  sql.one<DomainRow>("select d.*, (d.paused or o.paused) as paused from domains d join organizations o on o.id = d.org_id where d.id = $1", [id]);

export async function runScan(app: App, scanId: string) {
  const { db, prober, config } = app;
  const scan = await db.one("update scans set status = 'running', started_at = now(), heartbeat_at = now() where id = $1 and status = 'queued' returning *", [scanId]);
  if (!scan) return;
  const stats: Stats = { candidates: 0, probed: 0, total: 0, newAssets: 0, changes: 0, requests: 0, truncated: 0, wildcard: false, sources: {}, warnings: [] };
  const abort = new AbortController();
  // Pausing or cancelling takes effect within two seconds, mid-request if necessary.
  const watch = setInterval(async () => {
    try {
      const s = await db.one(
        `update scans s set heartbeat_at = now(), stats = $2 from domains d, organizations o
         where s.id = $1 and d.id = s.domain_id and o.id = s.org_id returning s.status, d.paused or o.paused or d.status <> 'verified' as stop`,
        [scanId, JSON.stringify(stats)],
      );
      if (!s || s.status !== "running" || s.stop) abort.abort(new Cancelled());
    } catch {
      // A database hiccup is not a cancellation; the next tick retries.
    }
  }, 2000);

  const keep = async (rs: Receipt[], sql: Sql = db) => {
    stats.requests += rs.length;
    if (rs.length)
      await sql.run(
        `insert into receipts (scan_id, at, proto, host, address, port, detail, outcome, ms)
         select $1, r.at, r.proto, r.host, r.address, r.port, r.detail, r.outcome, r.ms
         from jsonb_to_recordset($2::jsonb) as r(at timestamptz, proto text, host text, address text, port int, detail text, outcome text, ms int)`,
        [scanId, JSON.stringify(rs)],
      );
  };

  try {
    let domain = (await loadDomain(db, scan.domainId)) as DomainRow;
    if (domain.status !== "verified" || domain.paused) throw new Cancelled();
    const proof = await recheckOwnership(app, domain, scanId);
    await keep(proof.receipts);
    if (proof.warning) stats.warnings.push(proof.warning);
    if (!proof.ok) throw new Error(`Authorization lapsed. ${proof.warning}`);

    const scope: Scope = { root: domain.root, subdomains: domain.subdomains, exclude: domain.exclude };
    const found = await discover(app, domain, scope, scanId, stats, abort.signal, keep);
    const queue = [...found.keys()];
    const seen = new Set(queue);

    const probeAll = async (hosts: string[]) => {
      for (let i = 0; i < hosts.length; i += 40) {
        const batch = hosts.slice(i, i + 40);
        domain = (await loadDomain(db, scan.domainId)) as DomainRow; // scope may have been narrowed since
        const grant = prober.scanGrant(domain, scanId, batch.length);
        const current: Scope = { ...scope, exclude: domain.exclude };
        await pool(4, batch.filter((h) => inScope(h, current)), async (host) => {
          abort.signal.throwIfAborted();
          const r = await prober.probe(grant, host, abort.signal);
          for (const [name, detail] of related(r)) {
            if (!inScope(name, current) || seen.has(name)) continue;
            seen.add(name);
            found.set(name, { source: "reference", detail });
          }
          await store(app, domain, scanId, host, r, found.get(host) as Provenance, stats, keep);
          stats.probed++;
        });
      }
    };
    stats.total = queue.length;
    await probeAll(queue);

    // Names learned from certificates and DNS answers get one follow-up round.
    const extra = [...found.keys()].filter((h) => !queue.includes(h)).slice(0, Math.max(0, config.AEGIS_MAX_HOSTS_PER_SCAN - queue.length));
    if (extra.length) {
      const live = await resolveMany(app, domain, scanId, extra, abort.signal, keep);
      const alive = extra.filter((h) => exists(live[h]));
      stats.total += alive.length;
      await probeAll(alive);
    }

    await db.tx(async (sql) => {
      await sql.run("update scans set status = 'completed', finished_at = now(), stats = $2 where id = $1 and status = 'running'", [scanId, JSON.stringify(stats)]);
      await recordPosture(sql, scan.orgId);
    });
    await notifyScan(app, scan.orgId, scanId, domain.root);
  } catch (e) {
    const cancelled = e instanceof Cancelled || abort.signal.reason instanceof Cancelled;
    const message = cancelled ? "Stopped because the scan was cancelled or the domain was paused." : e instanceof Error ? e.message : String(e);
    await db.run("update scans set status = $2, finished_at = now(), stats = $3, error = $4 where id = $1 and status in ('running','cancelled')", [scanId, cancelled ? "cancelled" : "failed", JSON.stringify(stats), message]);
    if (!cancelled) console.error(`scan ${scanId} failed:`, e);
  } finally {
    clearInterval(watch);
  }
}

interface Provenance {
  source: "root" | "certificate_transparency" | "common_name" | "reference" | "manual" | "known";
  detail: string;
}

/** A dangling CNAME has no address but is very much part of the attack surface. */
const exists = (r: DnsResult | undefined) => !!r && (r.addresses.length + r.blockedAddresses.length > 0 || r.cnameChain.length > 0);

type Keep = (r: Receipt[]) => Promise<void>;

async function resolveMany(app: App, d: DomainRow, scanId: string, names: string[], signal: AbortSignal, keep: Keep) {
  const out: Record<string, DnsResult> = {};
  for (let i = 0; i < names.length; i += 100) {
    const batch = names.slice(i, i + 100);
    const r = await app.prober.resolve(app.prober.scanGrant(d, scanId, batch.length), batch, signal);
    await keep(r.receipts);
    Object.assign(out, r.results);
  }
  return out;
}

async function discover(app: App, d: DomainRow, scope: Scope, scanId: string, stats: Stats, signal: AbortSignal, keep: Keep) {
  const found = new Map<string, Provenance>([[d.root, { source: "root", detail: "Verified root domain" }]]);
  for (const a of await app.db.all("select hostname from assets where domain_id = $1 and state <> 'excluded'", [d.id]))
    if (!found.has(a.hostname) && inScope(a.hostname, scope)) found.set(a.hostname, { source: "known", detail: "" });

  if (!scope.subdomains) {
    stats.sources.subdomains = { status: "disabled", detail: "File verification covers the root host only. Verify by DNS to include subdomains." };
    return found;
  }

  const ct = await certificateTransparency(d.root, app.config, signal);
  stats.sources.certificateTransparency = { status: ct.status, detail: ct.detail };

  const probes = [0, 1].map(() => `aegis-${randomBytes(6).toString("hex")}.${d.root}`).filter((n) => inScope(n, scope));
  const guesses = COMMON_LABELS.map((l) => `${l}.${d.root}`).filter((n) => inScope(n, scope));
  const fromCt = ct.names.filter((n) => inScope(n, scope));
  const candidates = [...new Set([...fromCt, ...guesses])].filter((n) => !found.has(n));
  stats.candidates = candidates.length;
  const answers = await resolveMany(app, d, scanId, [...probes, ...candidates], signal, keep);

  // With a wildcard record every guess "exists". Only names that answer
  // differently, or that a certificate names explicitly, count as real.
  const wild = probes.map((p) => answers[p]).filter(exists) as DnsResult[];
  stats.wildcard = wild.length > 0;
  const signature = (r: DnsResult) => (r.cnameChain.length ? r.cnameChain.at(-1) : [...r.addresses, ...r.blockedAddresses].join()) as string;
  const wildSignatures = new Set(wild.map(signature));
  const ctSet = new Set(fromCt);
  let hits = 0;
  for (const n of candidates) {
    const r = answers[n];
    if (!r || !exists(r)) continue;
    if (ctSet.has(n)) found.set(n, { source: "certificate_transparency", detail: "Named in a logged certificate" });
    else if (!wildSignatures.has(signature(r))) {
      found.set(n, { source: "common_name", detail: "Conventional name that resolves" });
      hits++;
    }
  }
  stats.sources.commonNames = {
    status: "ok",
    detail: `${hits} of ${guesses.length} conventional names resolve${stats.wildcard ? "; wildcard answers were discarded" : ""}.`,
  };

  const max = app.config.AEGIS_MAX_HOSTS_PER_SCAN;
  if (found.size > max) {
    stats.truncated = found.size - max;
    stats.warnings.push(`${stats.truncated} hosts were skipped because of the ${max}-host limit (AEGIS_MAX_HOSTS_PER_SCAN).`);
    return new Map([...found].slice(0, max));
  }
  return found;
}

/** In-scope names mentioned by the target itself. */
function related(r: ProbeResult): [string, string][] {
  const out: [string, string][] = [];
  for (const n of r.tls.certificate?.names ?? []) if (!n.startsWith("*.")) out.push([n, `Listed on the certificate of ${r.hostname}`]);
  for (const n of r.dns.cnameChain) out.push([n, `CNAME target of ${r.hostname}`]);
  for (const n of r.dns.records.NS ?? []) out.push([n, `Name server of ${r.hostname}`]);
  for (const n of r.dns.records.MX ?? []) out.push([n.split(" ")[1] ?? "", `Mail server of ${r.hostname}`]);
  return out;
}

async function store(app: App, d: DomainRow, scanId: string, host: string, r: ProbeResult, from: Provenance, stats: Stats, keep: (r: Receipt[], sql: Sql) => Promise<void>) {
  const { receipts, ...result } = r;
  const now = new Date(r.observedAt);
  await app.db.tx(async (sql) => {
    const inserted = await sql.one(
      "insert into assets (org_id, domain_id, hostname, provenance, first_seen_at) values ($1,$2,$3,$4,$5) on conflict (domain_id, hostname) do nothing returning id",
      [d.orgId, d.id, host, JSON.stringify({ ...from, at: now }), now],
    );
    const asset = (await sql.one("select * from assets where domain_id = $1 and hostname = $2 for update", [d.id, host]))!;
    const change = (field: string, title: string, significance: string, before: unknown, after: unknown) =>
      sql.run("insert into changes (org_id, asset_id, scan_id, field, title, significance, before, after, at) values ($1,$2,$3,$4,$5,$6,$7,$8,$9)", [
        d.orgId, asset.id, scanId, field, title, significance, JSON.stringify(before), JSON.stringify(after), now,
      ]);

    const next = facts(r);
    const before = asset.baseline as Baseline;
    if (inserted) {
      stats.newAssets++;
      await change("asset", "Asset discovered", "notable", null, host);
      stats.changes++;
    } else {
      for (const c of diff(before, next)) {
        await change(c.field, c.title, c.significance, c.before, c.after);
        stats.changes++;
      }
    }
    await keep(receipts, sql);
    await sql.run("insert into observations (scan_id, asset_id, observed_at, result) values ($1,$2,$3,$4)", [scanId, asset.id, now, JSON.stringify(result)]);
    const checks = await reconcile(sql, { orgId: d.orgId, assetId: asset.id, criticality: asset.criticality, scanId }, { result: r, isRoot: host === d.root, subdomains: d.subdomains, now });
    const gone = r.dns.status === "nxdomain" && r.dns.cnameChain.length === 0;
    await sql.run(
      `update assets set baseline = baseline || $2::jsonb, checks = $3, last_scanned_at = $4,
         last_seen_at = case when $5 = 'ok' then $4 else last_seen_at end,
         state = case when state = 'excluded' then state when $6 then 'gone'::asset_state when $5 = 'error' then state else 'active' end where id = $1`,
      [asset.id, JSON.stringify(next), JSON.stringify(checks), now, r.dns.status, gone],
    );
  });
}

async function pool<T>(size: number, items: T[], f: (x: T) => Promise<void>) {
  const it = items[Symbol.iterator]();
  await Promise.all(
    Array.from({ length: size }, async () => {
      for (const x of it) await f(x);
    }),
  );
}
