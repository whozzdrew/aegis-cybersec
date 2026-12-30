import {
  type Context,
  type Criticality,
  evaluateAll,
  posture,
  RULES,
  SEVERITIES,
  type Severity,
  scoreFinding,
} from "@aegis/core";
import type { Sql } from "./db";

const rank = (s: Severity) => SEVERITIES.length - SEVERITIES.indexOf(s);
const ageDays = (from: Date, now: Date) => (now.getTime() - from.getTime()) / 86_400_000;

/**
 * Applies the rules to one observation. A finding is resolved only by a check
 * that ran and passed; "unknown" never opens or closes anything.
 */
export async function reconcile(
  sql: Sql,
  a: { orgId: string; assetId: string; criticality: Criticality; scanId: string },
  ctx: Context,
) {
  const existing = new Map(
    (await sql.all("select * from findings where asset_id = $1 for update", [a.assetId])).map((f) => [f.ruleId, f]),
  );
  const event = (id: string, kind: string, note = "") =>
    sql.run(
      "insert into finding_events (finding_id, org_id, scan_id, kind, actor, note) values ($1,$2,$3,$4,'system',$5)",
      [id, a.orgId, a.scanId, kind, note],
    );
  const checks: { rule: string; state: string; note: string }[] = [];

  for (const { rule, verdict } of evaluateAll(ctx)) {
    const f = existing.get(rule.id);
    checks.push({
      rule: rule.id,
      state: verdict.state,
      note: verdict.state === "fail" ? verdict.draft.title : verdict.why,
    });

    if (verdict.state === "unknown") {
      if (f && f.status !== "resolved")
        await sql.run("update findings set unverified_reason = $2 where id = $1", [f.id, verdict.why]);
      continue;
    }
    if (verdict.state === "pass") {
      if (!f || f.status === "resolved") continue;
      await sql.run(
        "update findings set status = 'resolved', resolved_at = $2, resolution = $3, unverified_reason = null, accepted_until = null where id = $1",
        [f.id, ctx.now, verdict.why],
      );
      await event(f.id, "resolved", verdict.why);
      continue;
    }

    const { severity, title, evidence } = verdict.draft;
    const reopened = f?.status === "resolved";
    const lapsed = f?.status === "accepted" && f.acceptedUntil && f.acceptedUntil <= ctx.now;
    const openedAt: Date = f && !reopened ? f.openedAt : ctx.now;
    const regressed = reopened || (f?.regressed ?? false);
    const risk = scoreFinding({ severity, criticality: a.criticality, ageDays: ageDays(openedAt, ctx.now), regressed });
    const status = !f || reopened || lapsed ? "open" : f.status;
    const row = (await sql.one(
      `insert into findings (org_id, asset_id, rule_id, title, severity, status, risk, risk_steps, evidence, regressed, first_seen_at, opened_at, last_seen_at, last_scan_id)
       values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$11,$13)
       on conflict (asset_id, rule_id) do update set title = excluded.title, severity = excluded.severity, status = excluded.status, risk = excluded.risk,
         risk_steps = excluded.risk_steps, evidence = excluded.evidence, regressed = excluded.regressed, opened_at = excluded.opened_at,
         last_seen_at = excluded.last_seen_at, last_scan_id = excluded.last_scan_id, unverified_reason = null, resolution = null, resolved_at = null,
         accepted_until = case when excluded.status = 'accepted' then findings.accepted_until end
       returning id`,
      [
        a.orgId,
        a.assetId,
        rule.id,
        title,
        severity,
        status,
        risk.score,
        JSON.stringify(risk.steps),
        JSON.stringify(evidence),
        regressed,
        ctx.now,
        openedAt,
        a.scanId,
      ],
    )) as { id: string };
    if (!f) await event(row.id, "opened");
    else if (reopened) await event(row.id, "reopened", "The condition was observed again after being resolved.");
    else if (lapsed) await event(row.id, "reopened", "The risk acceptance expired.");
    else if (rank(severity) > rank(f.severity)) await event(row.id, "escalated", `${f.severity} → ${severity}`);
  }
  return checks;
}

/** Recomputes priorities after an asset's criticality changes. */
export async function rescore(sql: Sql, assetId: string, criticality: Criticality) {
  const now = new Date();
  for (const f of await sql.all("select id, severity, opened_at, regressed from findings where asset_id = $1", [
    assetId,
  ])) {
    const r = scoreFinding({
      severity: f.severity,
      criticality,
      ageDays: ageDays(f.openedAt, now),
      regressed: f.regressed,
    });
    await sql.run("update findings set risk = $2, risk_steps = $3 where id = $1", [
      f.id,
      r.score,
      JSON.stringify(r.steps),
    ]);
  }
}

const WEB_RULES = RULES.filter((r) => r.category === "TLS" || r.category === "HTTP").map((r) => r.id);

/**
 * Accepted risk is a decision, not a fix, so it still counts against posture.
 * An asset nobody could look at counts for nothing: scoring it 100 would reward
 * being unreachable. Its open findings, if any, still count, so an outage cannot
 * improve the score either.
 */
export async function currentPosture(sql: Sql, orgId: string) {
  const rows = await sql.all<{ criticality: Criticality; worst: number; assessed: boolean }>(
    `select a.criticality, coalesce(max(f.risk), 0)::int as worst,
       count(f.id) > 0 or exists (select 1 from jsonb_array_elements(a.checks) k where k->>'state' <> 'unknown' and k->>'rule' = any($2)) as assessed
     from assets a left join findings f on f.asset_id = a.id and f.status <> 'resolved'
     where a.org_id = $1 and a.state = 'active' and a.last_scanned_at is not null group by a.id`,
    [orgId, WEB_RULES],
  );
  const assessed = rows.filter((r) => r.assessed);
  return { posture: posture(assessed), assets: assessed.length, unassessed: rows.length - assessed.length };
}

export async function recordPosture(sql: Sql, orgId: string) {
  const p = await currentPosture(sql, orgId);
  if (p.posture === null) return;
  await sql.run(
    `insert into posture_history (org_id, day, posture, open_findings, assets)
     select $1, (now() at time zone 'utc')::date, $2, (select count(*) from findings f join assets a on a.id = f.asset_id where f.org_id = $1 and f.status <> 'resolved' and a.state <> 'excluded'), $3
     on conflict (org_id, day) do update set posture = excluded.posture, open_findings = excluded.open_findings, assets = excluded.assets`,
    [orgId, p.posture, p.assets],
  );
}
