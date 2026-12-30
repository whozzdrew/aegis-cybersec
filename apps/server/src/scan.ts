import { randomBytes } from "node:crypto";
import {
  type Baseline,
  type DnsResult,
  diff,
  facts,
  inScope,
  type ProbeResult,
  type Receipt,
  type Scope,
} from "@aegis/core";
import { audit, SYSTEM } from "./audit";
import type { App } from "./context";
import type { Sql } from "./db";
import { COMMON_LABELS, certificateTransparency } from "./discovery";
import { reconcile, recordPosture } from "./findings";
import { notifyLapse, notifyScan } from "./notify";
import { type DomainRow, ProberError, type VerifyResult } from "./prober";

export class ScanConflict extends Error {}

export async function requestScan(sql: Sql, d: DomainRow, trigger: "manual" | "scheduled" | "api", by: string) {
  const row = await sql.one<{ id: string }>(
    `insert into scans (org_id, domain_id, trigger, requested_by) values ($1,$2,$3,$4)
     on conflict (domain_id) where status in ('queued','running') do nothing returning id`,
    [d.orgId, d.id, trigger, by],
  );
  if (!row) throw new ScanConflict(`A scan of ${d.root} is already in progress.`);
  await sql.run("update domains set next_scan_at = now() + make_interval(hours => interval_hours) where id = $1", [
    d.id,
  ]);
  return row.id;
}

export const enqueueScan = (app: App, id: string) =>
  app.jobs.send("scan", { id }, { retryLimit: 0, expireInSeconds: 6 * 3600 });

export async function saveReceipts(sql: Sql, domainId: string, scanId: string | null, rs: Receipt[]) {
  if (rs.length)
    await sql.run(
      `insert into receipts (domain_id, scan_id, at, proto, host, address, port, detail, outcome, ms)
       select $1, $2, r.at, r.proto, r.host, r.address, r.port, r.detail, r.outcome, r.ms
       from jsonb_to_recordset($3::jsonb) as r(at timestamptz, proto text, host text, address text, port int, detail text, outcome text, ms int)`,
      [domainId, scanId, JSON.stringify(rs)],
    );
}

/**
 * Confirms the ownership challenge is still published. A definite "missing"
 * gets a grace period, because DNS edits happen; after it, scanning stops. A
 * lookup that failed proves nothing either way and never ends an authorization.
 */
export async function recheckOwnership(app: App, d: DomainRow, r: VerifyResult) {
  if (r.outcome === "found") {
    await app.db.run(
      "update domains set last_proof_at = now(), last_check_at = now(), last_check_detail = $2, first_missing_at = null where id = $1",
      [d.id, r.detail],
    );
    return { ok: true, warning: null };
  }
  const warning = `Ownership could not be confirmed: ${r.detail}`;
  if (r.outcome === "error") {
    await app.db.run("update domains set last_check_at = now(), last_check_detail = $2 where id = $1", [
      d.id,
      r.detail,
    ]);
    return { ok: true, warning };
  }
  const lapsed = await app.db.tx(async (sql) => {
    const x = await sql.one(
      `update domains set last_check_at = now(), last_check_detail = $2, first_missing_at = coalesce(first_missing_at, now()),
         status = case when coalesce(first_missing_at, now()) <= now() - make_interval(secs => $3) then 'lapsed'::domain_status else status end where id = $1 returning status`,
      [d.id, r.detail, app.config.AEGIS_PROOF_GRACE_HOURS * 3600],
    );
    if (x?.status !== "lapsed") return false;
    await audit(sql, d.orgId, SYSTEM, "domain.lapsed", d.root, { reason: r.detail });
    return true;
  });
  if (lapsed) await notifyLapse(app, d, r.detail);
  return { ok: !lapsed, warning };
}

class Cancelled extends Error {}
class Excluded extends Error {}

interface Stats {
  candidates: number;
  probed: number;
  failedHosts: number;
  total: number;
  newAssets: number;
  changes: number;
  requests: number;
  truncated: number;
  wildcard: boolean;
  sources: Record<string, { status: string; detail: string }>;
  warnings: string[];
}

/** Final outcome. The request count comes from the receipts themselves, so the two can never disagree. */
const finish = (sql: Sql, scanId: string, status: string, stats: Stats, error: string | null, from: string[]) =>
  sql.run(
    `update scans set status = $2::scan_status, finished_at = now(), error = $4,
       stats = $3::jsonb || jsonb_build_object('requests', (select count(*) from receipts where scan_id = $1)) where id = $1 and status::text = any($5)`,
    [scanId, status, JSON.stringify(stats), error, from],
  );

const loadDomain = (sql: Sql, id: string) =>
  sql.one<DomainRow>(
    "select d.*, (d.paused or o.paused) as paused from domains d join organizations o on o.id = d.org_id where d.id = $1",
    [id],
  );

const scopeOf = (d: DomainRow): Scope => ({ root: d.root, subdomains: d.subdomains, exclude: d.exclude });
const message = (e: unknown) => (e instanceof Error ? e.message : String(e));

export async function runScan(app: App, scanId: string) {
  const { db, prober, config } = app;
  const scan = await db.one(
    "update scans set status = 'running', started_at = now(), heartbeat_at = now() where id = $1 and status = 'queued' returning *",
    [scanId],
  );
  if (!scan) return;
  const stats: Stats = {
    candidates: 0,
    probed: 0,
    failedHosts: 0,
    total: 0,
    newAssets: 0,
    changes: 0,
    requests: 0,
    truncated: 0,
    wildcard: false,
    sources: {},
    warnings: [],
  };
  const abort = new AbortController();
  const inFlight = new Map<string, AbortController>();

  /** The domain as it is now. Throws once it may no longer be scanned. */
  const authorized = async () => {
    const d = await loadDomain(db, scan.domainId);
    if (d?.status !== "verified" || d.paused) throw new Cancelled();
    return d;
  };
  // Pausing, cancelling or excluding takes effect within two seconds, mid-request if necessary.
  const watch = setInterval(async () => {
    try {
      const s = await db.one(
        "update scans set heartbeat_at = now(), stats = case when status = 'running' then $2 else stats end where id = $1 returning status",
        [scanId, JSON.stringify(stats)],
      );
      if (s?.status !== "running") return abort.abort(new Cancelled());
      const scope = scopeOf(await authorized());
      for (const [host, c] of inFlight) if (!inScope(host, scope)) c.abort(new Excluded());
    } catch (e) {
      if (e instanceof Cancelled) abort.abort(e);
      // A database hiccup is not a cancellation; the next tick retries.
    }
  }, 2000);

  const warn = (w: string) => {
    if (stats.warnings.length < 20 && !stats.warnings.includes(w)) stats.warnings.push(w);
  };
  const keep = async (rs: Receipt[]) => {
    await saveReceipts(db, scan.domainId, scanId, rs);
    stats.requests += rs.length;
  };
  /** Stores a call's receipts on their own, whether it succeeded, failed or was stopped. */
  const accounted: Accounted = async (call) => {
    try {
      const r = await call;
      await keep(r.receipts);
      return r;
    } catch (e) {
      if (e instanceof ProberError) {
        await keep(e.receipts);
        if (!e.accounted) warn("The prober stopped answering, so its last requests may be missing from the receipts.");
      }
      throw e;
    }
  };

  try {
    const domain = await authorized();
    const proof = await recheckOwnership(
      app,
      domain,
      await accounted(prober.verify(domain, domain.method as "dns" | "http", scanId)),
    );
    if (proof.warning) warn(proof.warning);
    if (!proof.ok) throw new Error(`Authorization lapsed. ${proof.warning}`);

    const found = await discover(app, domain, scopeOf(domain), scanId, stats, abort.signal, accounted);
    const queue = [...found.keys()];
    const seen = new Set(queue);

    const probeHost = async (host: string) => {
      const now = await authorized();
      const scope = scopeOf(now);
      if (!inScope(host, scope)) return;
      const stop = new AbortController();
      inFlight.set(host, stop);
      try {
        const r = await accounted(
          prober.probe(prober.scanGrant(now, scanId, 1), host, AbortSignal.any([abort.signal, stop.signal])),
        );
        abort.signal.throwIfAborted();
        for (const [name, detail] of related(r)) {
          if (!inScope(name, scope) || seen.has(name)) continue;
          seen.add(name);
          found.set(name, { source: "reference", detail });
        }
        await store(app, now, scanId, host, r, found.get(host) as Provenance, stats);
        stats.probed++;
      } catch (e) {
        abort.signal.throwIfAborted();
        if (e instanceof Cancelled) throw e;
        if (stop.signal.aborted) return;
        stats.failedHosts++;
        warn(`${host} could not be checked: ${message(e)}`);
        console.error(`scan ${scanId}, ${host}:`, e);
      } finally {
        inFlight.delete(host);
      }
    };
    stats.total = queue.length;
    await pool(4, queue, abort, probeHost);

    // Names learned from certificates and DNS answers get one follow-up round.
    const extra = [...found.keys()]
      .filter((h) => !queue.includes(h))
      .slice(0, Math.max(0, config.AEGIS_MAX_HOSTS_PER_SCAN - queue.length));
    if (extra.length) {
      const live = await resolveMany(app, await authorized(), scanId, extra, abort.signal, accounted);
      const alive = extra.filter((h) => exists(live[h]));
      stats.total += alive.length;
      await pool(4, alive, abort, probeHost);
    }
    if (stats.failedHosts && !stats.probed) throw new Error(`No host could be checked. ${stats.warnings.at(-1)}`);

    const completed = await db.tx(async (sql) => {
      const n = await finish(sql, scanId, "completed", stats, null, ["running"]);
      if (n) await recordPosture(sql, scan.orgId);
      return n > 0;
    });
    if (completed) await notifyScan(app, scan.orgId, scanId, domain.root);
  } catch (e) {
    const cancelled = e instanceof Cancelled;
    const why = cancelled ? "Stopped because the scan was cancelled or the domain was paused." : message(e);
    await finish(db, scanId, cancelled ? "cancelled" : "failed", stats, why, ["running", "cancelled"]);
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
const exists = (r: DnsResult | undefined) =>
  !!r && (r.addresses.length + r.blockedAddresses.length > 0 || r.cnameChain.length > 0);

type Accounted = <T extends { receipts: Receipt[] }>(call: Promise<T>) => Promise<T>;

async function resolveMany(
  app: App,
  d: DomainRow,
  scanId: string,
  names: string[],
  signal: AbortSignal,
  accounted: Accounted,
) {
  const out: Record<string, DnsResult> = {};
  for (let i = 0; i < names.length; i += 100) {
    const batch = names.slice(i, i + 100);
    const r = await accounted(app.prober.resolve(app.prober.scanGrant(d, scanId, batch.length), batch, signal)).catch(
      (e) => {
        signal.throwIfAborted();
        throw e;
      },
    );
    Object.assign(out, r.results);
  }
  return out;
}

async function discover(
  app: App,
  d: DomainRow,
  scope: Scope,
  scanId: string,
  stats: Stats,
  signal: AbortSignal,
  accounted: Accounted,
) {
  const found = new Map<string, Provenance>([[d.root, { source: "root", detail: "Verified root domain" }]]);
  for (const a of await app.db.all("select hostname from assets where domain_id = $1 and state <> 'excluded'", [d.id]))
    if (!found.has(a.hostname) && inScope(a.hostname, scope)) found.set(a.hostname, { source: "known", detail: "" });

  if (!scope.subdomains) {
    stats.sources.subdomains = {
      status: "disabled",
      detail: "File verification covers the root host only. Verify by DNS to include subdomains.",
    };
    return found;
  }

  const ct = await certificateTransparency(d.root, app.config, signal);
  stats.sources.certificateTransparency = { status: ct.status, detail: ct.detail };

  const probes = [0, 1, 2]
    .map(() => `aegis-${randomBytes(6).toString("hex")}.${d.root}`)
    .filter((n) => inScope(n, scope));
  const guesses = COMMON_LABELS.map((l) => `${l}.${d.root}`).filter((n) => inScope(n, scope));
  const fromCt = ct.names.filter((n) => inScope(n, scope));

  // With a wildcard record every guess "exists". A guess counts only if it has
  // nothing in common with what random names get, or if a certificate names it.
  const samples = Object.values(await resolveMany(app, d, scanId, probes, signal, accounted));
  const usable = samples.length === probes.length && samples.every((r) => r.failedTypes.length === 0);
  const targets = (r: DnsResult) => [...r.addresses, ...r.blockedAddresses, ...r.cnameChain];
  const wild = new Set(samples.flatMap(targets));
  stats.wildcard = wild.size > 0;

  const candidates = [...new Set([...fromCt, ...(usable ? guesses : [])])].filter((n) => !found.has(n));
  stats.candidates = candidates.length;
  const answers = await resolveMany(app, d, scanId, candidates, signal, accounted);
  const ctSet = new Set(fromCt);
  let hits = 0;
  for (const n of candidates) {
    const r = answers[n];
    if (!r || !exists(r)) continue;
    if (ctSet.has(n)) found.set(n, { source: "certificate_transparency", detail: "Named in a logged certificate" });
    else if (!stats.wildcard || (r.failedTypes.length === 0 && !targets(r).some((t) => wild.has(t)))) {
      found.set(n, { source: "common_name", detail: "Conventional name that resolves" });
      hits++;
    }
  }
  stats.sources.commonNames = usable
    ? {
        status: "ok",
        detail: `${hits} of ${guesses.length} conventional names resolve${stats.wildcard ? "; wildcard answers were discarded" : ""}.`,
      }
    : {
        status: "unavailable",
        detail: "Skipped: the resolver could not say whether the domain has a wildcard record.",
      };

  const max = app.config.AEGIS_MAX_HOSTS_PER_SCAN;
  if (found.size > max) {
    stats.truncated = found.size - max;
    stats.warnings.push(
      `${stats.truncated} hosts were skipped because of the ${max}-host limit (AEGIS_MAX_HOSTS_PER_SCAN).`,
    );
    return new Map([...found].slice(0, max));
  }
  return found;
}

/** In-scope names mentioned by the target itself. */
function related(r: ProbeResult): [string, string][] {
  const out: [string, string][] = [];
  for (const n of r.tls.certificate?.names ?? [])
    if (!n.startsWith("*.")) out.push([n, `Listed on the certificate of ${r.hostname}`]);
  for (const n of r.dns.cnameChain) out.push([n, `CNAME target of ${r.hostname}`]);
  for (const n of r.dns.records.NS ?? []) out.push([n, `Name server of ${r.hostname}`]);
  for (const n of r.dns.records.MX ?? []) out.push([n.split(" ")[1] ?? "", `Mail server of ${r.hostname}`]);
  return out;
}

async function store(
  app: App,
  d: DomainRow,
  scanId: string,
  host: string,
  r: ProbeResult,
  from: Provenance,
  stats: Stats,
) {
  const { receipts: _, ...result } = r;
  const now = new Date(r.observedAt);
  // Counted here and added only once the transaction is known to have worked.
  const n = await app.db.tx(async (sql) => {
    let changes = 0;
    const inserted = await sql.one(
      "insert into assets (org_id, domain_id, hostname, provenance, first_seen_at) values ($1,$2,$3,$4,$5) on conflict (domain_id, hostname) do nothing returning id",
      [d.orgId, d.id, host, JSON.stringify({ ...from, at: now }), now],
    );
    const asset = (await sql.one("select * from assets where domain_id = $1 and hostname = $2 for update", [
      d.id,
      host,
    ]))!;
    const change = (field: string, title: string, significance: string, before: unknown, after: unknown) =>
      sql.run(
        "insert into changes (org_id, asset_id, scan_id, field, title, significance, before, after, at) values ($1,$2,$3,$4,$5,$6,$7,$8,$9)",
        [d.orgId, asset.id, scanId, field, title, significance, JSON.stringify(before), JSON.stringify(after), now],
      );

    const next = facts(r);
    const before = asset.baseline as Baseline;
    if (inserted) {
      await change("asset", "Asset discovered", "notable", null, host);
      changes++;
    } else {
      for (const c of diff(before, next)) {
        await change(c.field, c.title, c.significance, c.before, c.after);
        changes++;
      }
    }
    await sql.run("insert into observations (scan_id, asset_id, observed_at, result) values ($1,$2,$3,$4)", [
      scanId,
      asset.id,
      now,
      JSON.stringify(result),
    ]);
    const checks = await reconcile(
      sql,
      { orgId: d.orgId, assetId: asset.id, criticality: asset.criticality, scanId },
      { result: r, isRoot: host === d.root, subdomains: d.subdomains, now },
    );
    const gone = r.dns.status === "nxdomain" && r.dns.cnameChain.length === 0;
    await sql.run(
      `update assets set baseline = baseline || $2::jsonb, checks = $3, last_scanned_at = $4,
         last_seen_at = case when $5 = 'ok' then $4 else last_seen_at end,
         state = case when state = 'excluded' then state when $6 then 'gone'::asset_state when $5 = 'error' then state else 'active' end where id = $1`,
      [asset.id, JSON.stringify(next), JSON.stringify(checks), now, r.dns.status, gone],
    );
    return { changes, added: inserted ? 1 : 0 };
  });
  stats.changes += n.changes;
  stats.newAssets += n.added;
}

/** Returns only when every worker has stopped, so nothing runs on after a scan has ended. */
async function pool<T>(size: number, items: T[], abort: AbortController, f: (x: T) => Promise<void>) {
  const it = items[Symbol.iterator]();
  await Promise.all(
    Array.from({ length: size }, async () => {
      try {
        for (const x of it) {
          abort.signal.throwIfAborted();
          await f(x);
        }
      } catch (e) {
        abort.abort(e); // keeps the first reason
      }
    }),
  );
  abort.signal.throwIfAborted();
}
