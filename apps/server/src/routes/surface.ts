import {
  CRITICALITIES,
  checkRootDomain,
  inScope,
  isWithin,
  normalizeHostname,
  RULE_BY_ID,
  RULES,
  SEVERITIES,
  type Severity,
  summarize,
  type Tier,
  tierOf,
} from "@aegis/core";
import { z } from "zod";
import { audit } from "../audit";
import type { App } from "../context";
import { randomToken } from "../crypto";
import { currentPosture, recordPosture, rescore } from "../findings";
import { HttpError, notFound, type Router } from "../http";
import { type DomainRow, ProberError } from "../prober";
import { enqueueScan, requestScan, ScanConflict, saveReceipts } from "../scan";

const org = z.object({ org: z.uuid() });
const byId = org.extend({ id: z.uuid() });
const page = z.object({
  limit: z.coerce.number().int().min(1).max(200).default(50),
  offset: z.coerce.number().int().min(0).default(0),
});
const like = (q: string) => `%${q.replace(/[\\%_]/g, "\\$&")}%`;
const csv = <const T extends readonly [string, ...string[]]>(values: T) =>
  z
    .string()
    .transform((s) => s.split(",").filter(Boolean))
    .pipe(z.array(z.enum(values)));

export function surfaceRoutes(r: Router, app: App) {
  const { db } = app;

  const getDomain = async (orgId: string, id: string) => {
    const d = await db.one<DomainRow>("select * from domains where id = $1 and org_id = $2", [id, orgId]);
    if (!d) throw notFound("The domain");
    return d;
  };

  r.add("GET", "/orgs/:org/domains", {
    auth: "viewer",
    tag: "Domains",
    summary: "List authorized domains",
    params: org,
    handler: (c) =>
      db.all(
        `select d.id, d.root, d.status, d.method, d.subdomains, d.paused, d.last_proof_at, d.next_scan_at, d.interval_hours,
           (select count(*)::int from assets a where a.domain_id = d.id and a.state = 'active') as assets,
           (select max(finished_at) from scans s where s.domain_id = d.id and s.status = 'completed') as last_scan_at
         from domains d where d.org_id = $1 order by d.root`,
        [c.orgId],
      ),
  });

  r.add("POST", "/orgs/:org/domains", {
    auth: "admin",
    tag: "Domains",
    summary: "Add a domain. Nothing is scanned until ownership is verified.",
    params: org,
    body: z.object({ domain: z.string().max(300) }),
    handler: async (c) => {
      const chk = checkRootDomain(c.body.domain);
      if (!chk.ok) throw new HttpError(400, "invalid_domain", chk.reason);
      return db.tx(async (sql) => {
        await sql.run("select pg_advisory_xact_lock(hashtextextended('domains:' || $1, 0))", [c.orgId]); // two overlapping domains cannot be added at once
        for (const d of await sql.all("select root from domains where org_id = $1", [c.orgId]))
          if (isWithin(chk.root, d.root) || isWithin(d.root, chk.root))
            throw new HttpError(
              409,
              "overlap",
              chk.root === d.root
                ? `${chk.root} has already been added.`
                : `${chk.root} overlaps with ${d.root}, which has already been added.`,
            );
        const d = await sql.one("insert into domains (org_id, root, challenge) values ($1,$2,$3) returning id, root", [
          c.orgId,
          chk.root,
          randomToken(24),
        ]);
        await audit(sql, c.orgId, c.actor, "domain.added", chk.root);
        return d;
      });
    },
  });

  r.add("GET", "/orgs/:org/domains/:id", {
    auth: "viewer",
    tag: "Domains",
    summary: "One domain, its scope and its verification challenge",
    params: byId,
    handler: async (c) => {
      const d = await getDomain(c.orgId, c.params.id);
      return {
        ...d,
        verification: {
          dns: { name: `_aegis-challenge.${d.root}`, type: "TXT", value: `aegis-verify=${d.challenge}` },
          http: { url: `https://${d.root}/.well-known/aegis-verification.txt`, content: `aegis-verify=${d.challenge}` },
        },
        scans: await db.all(
          "select id, status, trigger, created_at, finished_at, stats, error from scans where domain_id = $1 order by created_at desc limit 10",
          [d.id],
        ),
      };
    },
  });

  r.add("POST", "/orgs/:org/domains/:id/verify", {
    auth: "admin",
    tag: "Domains",
    summary: "Check the ownership challenge",
    params: byId,
    body: z.object({ method: z.enum(["dns", "http"]) }),
    limit: { max: 20, timeWindow: "5 minutes" },
    handler: async (c) => {
      const d = await getDomain(c.orgId, c.params.id);
      if (c.body.method === "http" && d.method === "dns" && d.status === "verified")
        throw new HttpError(
          409,
          "already_verified",
          `${d.root} is already verified by DNS, which covers its subdomains. A file would cover only ${d.root} itself.`,
        );
      const v = await app.prober.verify(d, c.body.method, `verify-${d.id}`).catch(async (e: Error) => {
        if (e instanceof ProberError) await saveReceipts(db, d.id, null, e.receipts);
        throw new HttpError(502, "prober_unavailable", e.message);
      });
      await saveReceipts(db, d.id, null, v.receipts);
      const verified = v.outcome === "found";
      await db.tx(async (sql) => {
        if (verified)
          await sql.run(
            `update domains set status = 'verified', method = $2, subdomains = $3, verified_at = coalesce(verified_at, now()), last_proof_at = now(),
               last_check_at = now(), last_check_detail = $4, first_missing_at = null, next_scan_at = coalesce(next_scan_at, now()) where id = $1`,
            [d.id, c.body.method, c.body.method === "dns", v.detail],
          );
        else
          await sql.run("update domains set last_check_at = now(), last_check_detail = $2 where id = $1", [
            d.id,
            v.detail,
          ]); // only a scan's own check can start the lapse clock
        await audit(sql, c.orgId, c.actor, verified ? "domain.verified" : "domain.verification_failed", d.root, {
          method: c.body.method,
          detail: v.detail,
        });
      });
      return { verified, detail: v.detail };
    },
  });

  r.add("GET", "/orgs/:org/domains/:id/receipts", {
    auth: "viewer",
    tag: "Domains",
    summary: "Network requests made by ownership checks outside a scan",
    params: byId,
    query: page,
    handler: async (c) => {
      const d = await getDomain(c.orgId, c.params.id);
      return {
        total: (
          await db.one("select count(*)::int as n from receipts where domain_id = $1 and scan_id is null", [d.id])
        )?.n,
        items: await db.all(
          "select id, at, proto, host, address, port, detail, outcome, ms from receipts where domain_id = $1 and scan_id is null order by id desc limit $2 offset $3",
          [d.id, c.query.limit, c.query.offset],
        ),
      };
    },
  });

  r.add("PATCH", "/orgs/:org/domains/:id", {
    auth: "admin",
    tag: "Domains",
    summary: "Change scope, pace or schedule",
    params: byId,
    body: z.object({
      exclude: z.array(z.string().max(300)).max(200).optional(),
      maxRps: z.number().min(0.5).max(10).optional(),
      intervalHours: z.number().int().min(1).max(720).optional(),
      paused: z.boolean().optional(),
    }),
    handler: async (c) => {
      const d = await getDomain(c.orgId, c.params.id);
      const exclude = c.body.exclude?.map((x) => {
        const h = normalizeHostname(x);
        if (!h || !isWithin(h, d.root) || h === d.root)
          throw new HttpError(400, "invalid_exclusion", `"${x}" is not a subdomain of ${d.root}.`);
        return h;
      });
      return db.tx(async (sql) => {
        const next = await sql.one<DomainRow>(
          `update domains set exclude = coalesce($2, exclude), max_rps = coalesce($3, max_rps), interval_hours = coalesce($4, interval_hours), paused = coalesce($5, paused),
             next_scan_at = case when $4::int is null then next_scan_at else least(next_scan_at, now() + make_interval(hours => $4)) end where id = $1 returning *`,
          [
            d.id,
            exclude ? [...new Set(exclude)].sort() : null,
            c.body.maxRps ?? null,
            c.body.intervalHours ?? null,
            c.body.paused ?? null,
          ],
        );
        if (exclude) {
          for (const a of await sql.all("select id, hostname, state from assets where domain_id = $1", [d.id])) {
            const out = exclude.some((x) => isWithin(a.hostname, x));
            if (out !== (a.state === "excluded"))
              await sql.run("update assets set state = $2 where id = $1", [a.id, out ? "excluded" : "active"]);
          }
          await recordPosture(sql, c.orgId);
        }
        await audit(sql, c.orgId, c.actor, "domain.scope_changed", d.root, {
          ...c.body,
          ...(exclude ? { exclude } : {}),
        });
        return next;
      });
    },
  });

  r.add("DELETE", "/orgs/:org/domains/:id", {
    auth: "admin",
    tag: "Domains",
    summary: "Remove a domain with its assets, findings and history",
    params: byId,
    handler: async (c) => {
      const d = await getDomain(c.orgId, c.params.id);
      await db.tx(async (sql) => {
        await sql.run("delete from domains where id = $1", [d.id]);
        await audit(sql, c.orgId, c.actor, "domain.removed", d.root);
        await recordPosture(sql, c.orgId);
      });
    },
  });

  r.add("GET", "/orgs/:org/scans", {
    auth: "viewer",
    tag: "Scans",
    summary: "List scans",
    params: org,
    query: page,
    handler: async (c) => ({
      total: (await db.one("select count(*)::int as n from scans where org_id = $1", [c.orgId]))?.n,
      items: await db.all(
        "select s.id, s.status, s.trigger, s.requested_by, s.created_at, s.started_at, s.finished_at, s.stats, s.error, d.root from scans s join domains d on d.id = s.domain_id where s.org_id = $1 order by s.created_at desc limit $2 offset $3",
        [c.orgId, c.query.limit, c.query.offset],
      ),
    }),
  });

  r.add("POST", "/orgs/:org/scans", {
    auth: "analyst",
    tag: "Scans",
    summary: "Start a scan of a verified domain",
    params: org,
    body: z.object({ domainId: z.uuid() }),
    handler: async (c) => {
      const d = await getDomain(c.orgId, c.body.domainId);
      const o = await db.one("select paused from organizations where id = $1", [c.orgId]);
      if (d.status !== "verified")
        throw new HttpError(
          409,
          "not_authorized",
          `${d.root} has not been verified. Prove ownership before scanning it.`,
        );
      if (d.paused || o?.paused)
        throw new HttpError(
          409,
          "paused",
          d.paused ? `Scanning of ${d.root} is paused.` : "Scanning is paused for the whole organization.",
        );
      try {
        const id = await db.tx(async (sql) => {
          const id = await requestScan(sql, d, c.user ? "manual" : "api", c.actor.label);
          await audit(sql, c.orgId, c.actor, "scan.requested", d.root, { scan: id });
          return id;
        });
        await enqueueScan(app, id);
        return { id };
      } catch (e) {
        if (e instanceof ScanConflict) throw new HttpError(409, "in_progress", e.message);
        throw e;
      }
    },
  });

  const getScan = async (orgId: string, id: string) => {
    const s = await db.one(
      "select s.*, d.root from scans s join domains d on d.id = s.domain_id where s.id = $1 and s.org_id = $2",
      [id, orgId],
    );
    if (!s) throw notFound("The scan");
    return s;
  };

  r.add("GET", "/orgs/:org/scans/:id", {
    auth: "viewer",
    tag: "Scans",
    summary: "One scan with its outcome",
    params: byId,
    handler: async (c) => {
      const s = await getScan(c.orgId, c.params.id);
      // Plain-language summary of the open findings on this scan's domain, grouped
      // by urgency. Deterministic and offline (core summarize over core tierOf).
      const open = await db.all<{ ruleId: string; severity: Severity; title: string; hostname: string }>(
        `select f.rule_id, f.severity, f.title, a.hostname from findings f join assets a on a.id = f.asset_id
         where a.domain_id = $1 and f.status in ('open','acknowledged') and a.state <> 'excluded'`,
        [s.domainId],
      );
      return {
        ...s,
        summary: summarize(open),
        events: await db.all(
          "select e.kind, f.id, f.title, f.severity, a.hostname from finding_events e join findings f on f.id = e.finding_id join assets a on a.id = f.asset_id where e.scan_id = $1 order by f.risk desc limit 200",
          [s.id],
        ),
        changes: await db.all(
          "select c.id, c.title, c.significance, c.asset_id, a.hostname from changes c join assets a on a.id = c.asset_id where c.scan_id = $1 order by c.id limit 200",
          [s.id],
        ),
      };
    },
  });

  r.add("GET", "/orgs/:org/scans/:id/receipts", {
    auth: "viewer",
    tag: "Scans",
    summary: "Every network request the scan made",
    params: byId,
    query: page.extend({
      proto: z.enum(["dns", "tcp", "tls", "http", "https"]).optional(),
      q: z.string().max(253).optional(),
    }),
    handler: async (c) => {
      const s = await getScan(c.orgId, c.params.id);
      const where = "scan_id = $1 and ($2::text is null or proto = $2) and ($3::text is null or host ilike $3)";
      const p = [s.id, c.query.proto ?? null, c.query.q ? like(c.query.q) : null];
      return {
        total: (await db.one(`select count(*)::int as n from receipts where ${where}`, p))?.n,
        items: await db.all(
          `select id, at, proto, host, address, port, detail, outcome, ms from receipts where ${where} order by id limit $4 offset $5`,
          [...p, c.query.limit, c.query.offset],
        ),
      };
    },
  });

  r.add("POST", "/orgs/:org/scans/:id/cancel", {
    auth: "analyst",
    tag: "Scans",
    summary: "Stop a scan",
    params: byId,
    handler: async (c) => {
      const s = await getScan(c.orgId, c.params.id);
      await db.tx(async (sql) => {
        if (
          !(await sql.run(
            "update scans set status = 'cancelled', finished_at = now() where id = $1 and status in ('queued','running')",
            [s.id],
          ))
        )
          throw new HttpError(409, "finished", "The scan has already finished.");
        await audit(sql, c.orgId, c.actor, "scan.cancelled", s.root, { scan: s.id });
      });
    },
  });

  r.add("GET", "/orgs/:org/assets", {
    auth: "viewer",
    tag: "Assets",
    summary: "Search the asset inventory",
    params: org,
    query: page.extend({
      q: z.string().max(253).optional(),
      state: z.enum(["active", "gone", "excluded"]).optional(),
      domainId: z.uuid().optional(),
      criticality: z.enum(CRITICALITIES).optional(),
      sort: z.enum(["risk", "name", "recent"]).default("risk"),
    }),
    handler: async (c) => {
      const q = c.query;
      const where =
        "a.org_id = $1 and ($2::text is null or a.hostname ilike $2 or exists (select 1 from unnest(a.tags) t where t ilike $2) or a.owner ilike $2) and ($3::asset_state is null or a.state = $3) and ($4::uuid is null or a.domain_id = $4) and ($5::criticality is null or a.criticality = $5)";
      const p = [c.orgId, q.q ? like(q.q) : null, q.state ?? null, q.domainId ?? null, q.criticality ?? null];
      const order = { risk: "worst desc, a.hostname", name: "a.hostname", recent: "a.first_seen_at desc, a.hostname" }[
        q.sort
      ];
      return {
        total: (await db.one(`select count(*)::int as n from assets a where ${where}`, p))?.n,
        items: await db.all(
          `select a.id, a.hostname, a.state, a.criticality, a.owner, a.tags, a.first_seen_at, a.last_scanned_at, a.provenance->>'source' as source,
             a.baseline->'dns.address' as addresses, a.baseline->>'tls.expires' as tls_expires,
             coalesce(max(f.risk),0)::int as worst, count(f.id)::int as findings, max(f.severity) as severity
           from assets a left join findings f on f.asset_id = a.id and f.status <> 'resolved' where ${where} group by a.id order by ${order} limit $6 offset $7`,
          [...p, q.limit, q.offset],
        ),
      };
    },
  });

  r.add("POST", "/orgs/:org/assets", {
    auth: "analyst",
    tag: "Assets",
    summary: "Add a hostname by hand. It must be inside a verified domain.",
    params: org,
    body: z.object({ hostname: z.string().max(300) }),
    handler: async (c) => {
      const h = normalizeHostname(c.body.hostname);
      if (!h) throw new HttpError(400, "invalid_hostname", "Enter a hostname such as app.example.com.");
      const d = (
        await db.all<DomainRow>("select * from domains where org_id = $1 and status = 'verified'", [c.orgId])
      ).find((x) => inScope(h, x));
      if (!d) throw new HttpError(409, "out_of_scope", `${h} is not inside any verified domain's scope.`);
      return db.tx(async (sql) => {
        const a = await sql.one(
          "insert into assets (org_id, domain_id, hostname, provenance) values ($1,$2,$3,$4) on conflict (domain_id, hostname) do nothing returning id, hostname",
          [c.orgId, d.id, h, JSON.stringify({ source: "manual", detail: `Added by ${c.actor.label}`, at: new Date() })],
        );
        if (!a) throw new HttpError(409, "exists", `${h} is already in the inventory.`);
        await audit(sql, c.orgId, c.actor, "asset.added", h);
        return a;
      });
    },
  });

  r.add("GET", "/orgs/:org/assets/:id", {
    auth: "viewer",
    tag: "Assets",
    summary: "One asset with its latest observation and checks",
    params: byId,
    handler: async (c) => {
      const a = await db.one(
        "select a.*, d.root from assets a join domains d on d.id = a.domain_id where a.id = $1 and a.org_id = $2",
        [c.params.id, c.orgId],
      );
      if (!a) throw notFound("The asset");
      return {
        ...a,
        checks: a.checks.map((k: { rule: string }) => ({
          ...k,
          name: RULE_BY_ID.get(k.rule)?.check ?? k.rule,
          category: RULE_BY_ID.get(k.rule)?.category,
        })),
        observation: await db.one(
          "select observed_at, scan_id, result from observations where asset_id = $1 order by observed_at desc limit 1",
          [a.id],
        ),
        findings: await db.all(
          "select id, title, severity, status, risk, opened_at, resolved_at from findings where asset_id = $1 order by status = 'resolved', risk desc",
          [a.id],
        ),
        changes: await db.all(
          "select id, at, field, title, significance, before, after from changes where asset_id = $1 order by at desc, id desc limit 100",
          [a.id],
        ),
      };
    },
  });

  r.add("PATCH", "/orgs/:org/assets/:id", {
    auth: "analyst",
    tag: "Assets",
    summary: "Set criticality, owner, tags or notes",
    params: byId,
    body: z.object({
      criticality: z.enum(CRITICALITIES).optional(),
      owner: z.string().trim().max(200).optional(),
      notes: z.string().max(5000).optional(),
      tags: z.array(z.string().trim().min(1).max(40)).max(20).optional(),
    }),
    handler: async (c) =>
      db.tx(async (sql) => {
        const b = c.body;
        const a = await sql.one(
          "update assets set criticality = coalesce($3, criticality), owner = coalesce($4, owner), notes = coalesce($5, notes), tags = coalesce($6, tags) where id = $1 and org_id = $2 returning id, hostname, criticality, owner, notes, tags",
          [
            c.params.id,
            c.orgId,
            b.criticality ?? null,
            b.owner ?? null,
            b.notes ?? null,
            b.tags ? [...new Set(b.tags)] : null,
          ],
        );
        if (!a) throw notFound("The asset");
        if (b.criticality) {
          await rescore(sql, a.id, b.criticality);
          await recordPosture(sql, c.orgId);
        }
        await audit(sql, c.orgId, c.actor, "asset.updated", a.hostname, {
          fields: Object.keys(b),
          ...(b.criticality ? { criticality: b.criticality } : {}),
        });
        return a;
      }),
  });

  const STATUS = ["open", "acknowledged", "accepted", "resolved"] as const;
  r.add("GET", "/orgs/:org/findings", {
    auth: "viewer",
    tag: "Findings",
    summary: "List findings by priority",
    params: org,
    query: page.extend({
      status: csv(STATUS).optional(),
      severity: csv(SEVERITIES).optional(),
      rule: z.string().max(60).optional(),
      q: z.string().max(253).optional(),
      domainId: z.uuid().optional(),
    }),
    handler: async (c) => {
      const q = c.query;
      const from =
        "from findings f join assets a on a.id = f.asset_id where f.org_id = $1 and a.state <> 'excluded' and f.status::text = any($2) and ($3::text[] is null or f.severity::text = any($3)) and ($4::text is null or f.rule_id = $4) and ($5::text is null or f.title ilike $5 or a.hostname ilike $5) and ($6::uuid is null or a.domain_id = $6)";
      const p = [
        c.orgId,
        q.status?.length ? q.status : ["open", "acknowledged"],
        q.severity?.length ? q.severity : null,
        q.rule ?? null,
        q.q ? like(q.q) : null,
        q.domainId ?? null,
      ];
      return {
        total: (await db.one(`select count(*)::int as n ${from}`, p))?.n,
        items: await db.all(
          `select f.id, f.rule_id, f.title, f.severity, f.status, f.risk, f.regressed, f.opened_at, f.last_seen_at, f.resolved_at, f.accepted_until, f.unverified_reason, a.id as asset_id, a.hostname, a.criticality ${from} order by f.risk desc, f.opened_at, a.hostname limit $7 offset $8`,
          [...p, q.limit, q.offset],
        ),
      };
    },
  });

  r.add("GET", "/orgs/:org/triage", {
    auth: "viewer",
    tag: "Findings",
    summary: "Open findings grouped by urgency: urgent, high, later (core tierOf)",
    params: org,
    handler: async (c) => {
      type Row = { id: string; ruleId: string; title: string; severity: Severity; hostname: string; risk: number };
      const rows = await db.all<Row>(
        `select f.id, f.rule_id, f.title, f.severity, f.risk, a.hostname
         from findings f join assets a on a.id = f.asset_id
         where f.org_id = $1 and f.status in ('open','acknowledged') and a.state <> 'excluded'
         order by f.risk desc, f.opened_at, a.hostname`,
        [c.orgId],
      );
      const buckets: Record<Tier, (Row & { tier: Tier })[]> = { urgent: [], high: [], later: [] };
      const counts: Record<Tier, number> = { urgent: 0, high: 0, later: 0 };
      for (const f of rows) {
        const tier = tierOf(f.ruleId, f.severity);
        counts[tier]++;
        buckets[tier].push({ ...f, tier });
      }
      return { counts, urgent: buckets.urgent, high: buckets.high, later: buckets.later };
    },
  });

  r.add("GET", "/orgs/:org/findings/:id", {
    auth: "viewer",
    tag: "Findings",
    summary: "One finding with evidence, scoring and history",
    params: byId,
    handler: async (c) => {
      const f = await db.one(
        "select f.*, a.hostname, a.criticality from findings f join assets a on a.id = f.asset_id where f.id = $1 and f.org_id = $2",
        [c.params.id, c.orgId],
      );
      if (!f) throw notFound("The finding");
      const rule = RULE_BY_ID.get(f.ruleId);
      return {
        ...f,
        rule: rule && {
          id: rule.id,
          name: rule.name,
          category: rule.category,
          rationale: rule.rationale,
          fix: rule.fix,
          references: rule.references,
          reproduce: rule.reproduce(f.hostname),
        },
        events: await db.all(
          "select id, kind, actor, note, scan_id, at from finding_events where finding_id = $1 order by at desc, id desc",
          [f.id],
        ),
      };
    },
  });

  r.add("PATCH", "/orgs/:org/findings/:id", {
    auth: "analyst",
    tag: "Findings",
    summary: "Triage a finding. Only a scan can resolve one.",
    params: byId,
    body: z.object({
      status: z.enum(["open", "acknowledged", "accepted"]).optional(),
      note: z.string().trim().max(2000).default(""),
      acceptedUntil: z.iso.datetime().optional(),
    }),
    handler: async (c) =>
      db.tx(async (sql) => {
        const b = c.body;
        const f = await sql.one(
          "select f.*, a.hostname from findings f join assets a on a.id = f.asset_id where f.id = $1 and f.org_id = $2 for update of f",
          [c.params.id, c.orgId],
        );
        if (!f) throw notFound("The finding");
        if (!b.status && !b.note) throw new HttpError(400, "invalid", "Write a note or choose a status.");
        if (b.status) {
          if (f.status === "resolved") throw new HttpError(409, "resolved", "This finding is already resolved.");
          if (b.status === "accepted") {
            if (!b.note) throw new HttpError(400, "note_required", "Explain why the risk is acceptable.");
            const until = b.acceptedUntil ? new Date(b.acceptedUntil) : null;
            if (!until || until <= new Date() || until.getTime() > Date.now() + 366 * 86_400_000)
              throw new HttpError(400, "expiry_required", "Choose an expiry date within the next year.");
          }
          await sql.run("update findings set status = $2, accepted_until = $3 where id = $1", [
            f.id,
            b.status,
            b.status === "accepted" ? b.acceptedUntil : null,
          ]);
        }
        const kind = !b.status ? "note" : b.status === "open" ? "reopened" : b.status;
        await sql.run("insert into finding_events (finding_id, org_id, kind, actor, note) values ($1,$2,$3,$4,$5)", [
          f.id,
          c.orgId,
          kind,
          c.actor.label,
          b.note,
        ]);
        await audit(sql, c.orgId, c.actor, `finding.${kind}`, `${f.ruleId} on ${f.hostname}`, {
          note: b.note,
          ...(b.acceptedUntil ? { acceptedUntil: b.acceptedUntil } : {}),
        });
      }),
  });

  r.add("GET", "/orgs/:org/changes", {
    auth: "viewer",
    tag: "Changes",
    summary: "What changed on the attack surface",
    params: org,
    query: page.extend({
      significance: csv(["important", "notable", "routine"]).optional(),
      q: z.string().max(253).optional(),
    }),
    handler: async (c) => {
      const where =
        "c.org_id = $1 and ($2::text[] is null or c.significance = any($2)) and ($3::text is null or c.title ilike $3 or a.hostname ilike $3)";
      const p = [
        c.orgId,
        c.query.significance?.length ? c.query.significance : null,
        c.query.q ? like(c.query.q) : null,
      ];
      return {
        total: (
          await db.one(`select count(*)::int as n from changes c join assets a on a.id = c.asset_id where ${where}`, p)
        )?.n,
        items: await db.all(
          `select c.id, c.at, c.field, c.title, c.significance, c.before, c.after, c.scan_id, c.asset_id, a.hostname from changes c join assets a on a.id = c.asset_id where ${where} order by c.at desc, c.id desc limit $4 offset $5`,
          [...p, c.query.limit, c.query.offset],
        ),
      };
    },
  });

  r.add("GET", "/orgs/:org/overview", {
    auth: "viewer",
    tag: "Overview",
    summary: "The numbers behind the overview page",
    params: org,
    handler: async (c) => {
      const id = [c.orgId];
      const [p, severity, history, top, changes, certificates, domains, active, last, week] = await Promise.all([
        currentPosture(db, c.orgId),
        db.all(
          "select f.severity, count(*)::int as n from findings f join assets a on a.id = f.asset_id where f.org_id = $1 and f.status in ('open','acknowledged') and a.state <> 'excluded' group by 1",
          id,
        ),
        db.all(
          "select day::text, posture, open_findings, assets from posture_history where org_id = $1 and day > now() - interval '90 days' order by day",
          id,
        ),
        db.all(
          "select f.id, f.title, f.severity, f.risk, f.status, f.opened_at, a.hostname from findings f join assets a on a.id = f.asset_id where f.org_id = $1 and f.status in ('open','acknowledged') and a.state <> 'excluded' order by f.risk desc, f.opened_at, a.hostname limit 7",
          id,
        ),
        db.all(
          `with c as (
             select c.*, a.hostname, a.domain_id, case when c.field = 'asset' then count(*) over (partition by c.scan_id, c.field) else 0 end as found
             from changes c join assets a on a.id = c.asset_id where c.org_id = $1 and c.significance <> 'routine')
           select id, at, title, significance, scan_id, asset_id, hostname from c where found < 3 or scan_id is null
           union all
           select max(c.id), max(c.at), max(c.found) || ' assets discovered', 'notable', c.scan_id, null, max(d.root)
           from c join domains d on d.id = c.domain_id where found >= 3 and scan_id is not null group by c.scan_id
           order by at desc, id desc limit 9`,
          id,
        ),
        db.all(
          "select id, hostname, baseline->>'tls.expires' as expires, baseline->>'tls.issuer' as issuer from assets where org_id = $1 and state = 'active' and baseline ? 'tls.expires' order by 3",
          id,
        ),
        db.all("select id, root, status, paused from domains where org_id = $1 order by root", id),
        db.all(
          "select s.id, s.status, s.stats, d.root from scans s join domains d on d.id = s.domain_id where s.org_id = $1 and s.status in ('queued','running')",
          id,
        ),
        db.one(
          "select s.id, s.status, s.finished_at, s.error, s.stats, d.root from scans s join domains d on d.id = s.domain_id where s.org_id = $1 and s.status in ('completed','failed') order by s.finished_at desc limit 1",
          id,
        ),
        db.one(
          "select count(distinct finding_id) filter (where kind in ('opened','reopened'))::int as opened, count(distinct finding_id) filter (where kind = 'resolved')::int as resolved from finding_events where org_id = $1 and at > now() - interval '7 days'",
          id,
        ),
      ]);
      // Three-bucket board (urgent/high/later) over open findings, via core tierOf.
      const tierRows = await db.all<{ ruleId: string; severity: Severity }>(
        "select f.rule_id, f.severity from findings f join assets a on a.id = f.asset_id where f.org_id = $1 and f.status in ('open','acknowledged') and a.state <> 'excluded'",
        id,
      );
      const tiers: Record<Tier, number> = { urgent: 0, high: 0, later: 0 };
      for (const f of tierRows) tiers[tierOf(f.ruleId, f.severity)]++;
      return {
        posture: p.posture,
        scannedAssets: p.assets,
        unassessedAssets: p.unassessed,
        tiers,
        severity: Object.fromEntries(severity.map((s) => [s.severity, s.n])),
        history,
        top,
        changes,
        certificates,
        domains,
        activeScans: active,
        lastScan: last,
        week,
        unknownChecks: (
          await db.one(
            "select count(*)::int as n from assets a, jsonb_array_elements(a.checks) k where a.org_id = $1 and a.state = 'active' and k->>'state' = 'unknown'",
            id,
          )
        )?.n,
      };
    },
  });

  r.add("GET", "/orgs/:org/search", {
    auth: "viewer",
    tag: "Overview",
    summary: "Search assets, findings and domains",
    params: org,
    query: z.object({ q: z.string().trim().min(1).max(253) }),
    handler: async (c) => {
      const p = [c.orgId, like(c.query.q)];
      const [assets, findings, domains] = await Promise.all([
        db.all(
          "select id, hostname, state from assets where org_id = $1 and (hostname ilike $2 or owner ilike $2) order by length(hostname) limit 6",
          p,
        ),
        db.all(
          "select f.id, f.title, f.severity, f.status, a.hostname from findings f join assets a on a.id = f.asset_id where f.org_id = $1 and (f.title ilike $2 or a.hostname ilike $2) order by f.status = 'resolved', f.risk desc limit 6",
          p,
        ),
        db.all("select id, root, status from domains where org_id = $1 and root ilike $2 order by root limit 4", p),
      ]);
      return { assets, findings, domains };
    },
  });

  r.add("GET", "/rules", {
    auth: "public",
    tag: "Findings",
    summary: "Every check Aegis performs and why",
    handler: async () =>
      RULES.map(({ id, category, name, rationale, fix, references }) => ({
        id,
        category,
        name,
        rationale,
        fix,
        references,
      })),
  });
}
