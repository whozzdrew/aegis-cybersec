import type { App } from "./context";
import type { Sql } from "./db";
import { currentPosture } from "./findings";
import { sendMail } from "./notify";

export interface ReportContent {
  organization: string;
  posture: number | null;
  postureBefore: number | null;
  assets: number;
  unassessed: number;
  domains: { root: string; status: string }[];
  severity: Record<string, number>;
  opened: number;
  resolved: number;
  accepted: number;
  top: { title: string; hostname: string; severity: string; risk: number; status: string; openedAt: string }[];
  changes: { title: string; hostname: string; at: string }[];
  expiring: { hostname: string; expires: string }[];
  scans: { completed: number; failed: number; requests: number };
}

export async function generateReport(
  sql: Sql,
  orgId: string,
  start: Date,
  end: Date,
  by: string,
  scheduleId: string | null = null,
) {
  const p = [orgId, start, end];
  const now = await currentPosture(sql, orgId);
  const n = async (q: string, params: unknown[] = p) => ((await sql.one(q, params)) ?? {}).n as number;
  const content: ReportContent = {
    organization: ((await sql.one("select name from organizations where id = $1", [orgId])) ?? {}).name,
    posture: now.posture,
    postureBefore:
      (
        await sql.one(
          "select posture from posture_history where org_id = $1 and day <= ($2::timestamptz at time zone 'utc')::date order by day desc limit 1",
          [orgId, start],
        )
      )?.posture ?? null,
    assets: now.assets,
    unassessed: now.unassessed,
    domains: await sql.all("select root, status from domains where org_id = $1 order by root", [orgId]),
    severity: Object.fromEntries(
      (
        await sql.all(
          "select f.severity, count(*)::int as n from findings f join assets a on a.id = f.asset_id where f.org_id = $1 and f.status in ('open','acknowledged') and a.state <> 'excluded' group by 1",
          [orgId],
        )
      ).map((r) => [r.severity, r.n]),
    ),
    opened: await n(
      "select count(distinct e.finding_id)::int as n from finding_events e join findings f on f.id = e.finding_id join assets a on a.id = f.asset_id where e.org_id = $1 and a.state <> 'excluded' and e.kind in ('opened','reopened') and e.at >= $2 and e.at < $3",
    ),
    resolved: await n(
      "select count(distinct e.finding_id)::int as n from finding_events e join findings f on f.id = e.finding_id join assets a on a.id = f.asset_id where e.org_id = $1 and a.state <> 'excluded' and e.kind = 'resolved' and e.at >= $2 and e.at < $3",
    ),
    accepted: await n(
      "select count(*)::int as n from findings f join assets a on a.id = f.asset_id where f.org_id = $1 and f.status = 'accepted' and a.state <> 'excluded'",
      [orgId],
    ),
    top: await sql.all(
      "select f.title, a.hostname, f.severity, f.risk, f.status, f.opened_at from findings f join assets a on a.id = f.asset_id where f.org_id = $1 and f.status in ('open','acknowledged') and a.state <> 'excluded' order by f.risk desc, a.hostname limit 15",
      [orgId],
    ),
    changes: await sql.all(
      "select c.title, a.hostname, c.at from changes c join assets a on a.id = c.asset_id where c.org_id = $1 and a.state <> 'excluded' and c.at >= $2 and c.at < $3 and c.significance = 'important' order by c.at desc limit 25",
      p,
    ),
    expiring: await sql.all(
      "select hostname, baseline->>'tls.expires' as expires from assets where org_id = $1 and state = 'active' and (baseline->>'tls.expires')::timestamptz < $2::timestamptz + interval '45 days' order by 2 limit 25",
      [orgId, end],
    ),
    scans: (await sql.one(
      "select count(*) filter (where status = 'completed')::int as completed, count(*) filter (where status = 'failed')::int as failed, coalesce(sum((stats->>'requests')::int),0)::int as requests from scans where org_id = $1 and created_at >= $2 and created_at < $3",
      p,
    )) as ReportContent["scans"],
  };
  const row = await sql.one(
    "insert into reports (org_id, schedule_id, period_start, period_end, content, created_by) values ($1,$2,$3,$4,$5,$6) returning id",
    [orgId, scheduleId, start, end, JSON.stringify(content), by],
  );
  return { id: row?.id as string, content };
}

const esc = (v: unknown) => String(v ?? "").replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
const day = (d: string | Date) => new Date(d).toISOString().slice(0, 10);

/** A single file with no scripts or remote assets, fit for email and printing. */
export function renderReport(c: ReportContent, start: Date, end: Date): string {
  const table = (head: string[], rows: unknown[][], empty: string) =>
    rows.length
      ? `<table><thead><tr>${head.map((h) => `<th scope="col">${esc(h)}</th>`).join("")}</tr></thead><tbody>${rows.map((r) => `<tr>${r.map((x) => `<td>${esc(x)}</td>`).join("")}</tr>`).join("")}</tbody></table>`
      : `<p class="muted">${esc(empty)}</p>`;
  const delta = c.posture !== null && c.postureBefore !== null ? c.posture - c.postureBefore : null;
  const stat = (v: unknown, l: string) => `<div><b>${esc(v)}</b><span>${esc(l)}</span></div>`;
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>${esc(c.organization)} attack surface report</title>
<style>body{font:15px/1.55 system-ui,sans-serif;color:#161b26;max-width:820px;margin:48px auto;padding:0 24px}h1{font-size:28px;line-height:1.2;margin:0 0 4px}h2{font-size:18px;margin:36px 0 10px}.muted{color:#5b6475}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:20px;margin:28px 0;padding:20px 0;border-block:1px solid #d9dee8}.stats b{display:block;font-size:28px;font-variant-numeric:tabular-nums}.stats span{color:#5b6475;font-size:13px}
table{width:100%;border-collapse:collapse;font-size:14px}th,td{text-align:left;padding:8px 12px 8px 0;border-bottom:1px solid #e6e9f0;overflow-wrap:anywhere;vertical-align:top}th{color:#5b6475;font-weight:500}@media print{body{margin:0}}</style></head><body>
<h1>${esc(c.organization)} attack surface report</h1><p class="muted">${day(start)} to ${day(end)} (UTC)</p>
<div class="stats">${stat(c.posture ?? "Not scored", delta === null ? "Posture out of 100" : `Posture out of 100 (${delta >= 0 ? "+" : ""}${delta} in period)`)}${stat(c.assets, "Scanned assets")}${stat(c.opened, "Findings opened")}${stat(c.resolved, "Findings resolved")}${stat(c.accepted, "Accepted risks")}</div>
<h2>Fix first</h2>${table(
    ["Priority", "Severity", "Finding", "Host", "Open since"],
    c.top.map((t) => [t.risk, t.severity, t.title, t.hostname, day(t.openedAt)]),
    "No open findings.",
  )}
<h2>Important changes</h2>${table(
    ["Date", "Change", "Host"],
    c.changes.map((x) => [day(x.at), x.title, x.hostname]),
    "No important changes were observed in this period.",
  )}
<h2>Certificates expiring within 45 days</h2>${table(
    ["Expires", "Host"],
    c.expiring.map((x) => [day(x.expires), x.hostname]),
    "None.",
  )}
<h2>Coverage</h2><p>${c.scans.completed} completed and ${c.scans.failed} failed scans made ${c.scans.requests} network requests. Every request is listed in the scan's receipts.${c.unassessed ? ` ${c.unassessed} ${c.unassessed === 1 ? "asset" : "assets"} could not be assessed and ${c.unassessed === 1 ? "is" : "are"} not part of the score.` : ""}</p>
${table(
  ["Domain", "Authorization"],
  c.domains.map((d) => [d.root, d.status]),
  "No domains have been added.",
)}
<p class="muted">Aegis reports what it observed from outside. An absent finding means the check passed or did not apply, not that the system is secure.</p></body></html>`;
}

export async function runScheduledReport(app: App, scheduleId: string, dueAt: string) {
  const s = await app.db.one("select * from report_schedules where id = $1", [scheduleId]);
  if (!s) return;
  const end = new Date(dueAt);
  // Counted back on the schedule's own calendar: in UTC, a month ending late on the 31st would start on the wrong day.
  const step = { daily: "1 day", weekly: "7 days", monthly: "1 month" }[s.frequency as "daily" | "weekly" | "monthly"];
  const start = (
    (await app.db.one("select (($1::timestamptz at time zone $2) - $3::interval) at time zone $2 as at", [
      end,
      s.timezone,
      step,
    ])) as { at: Date }
  ).at;
  // A retry after a mail failure must not create a second report.
  const existing = await app.db.one("select id, content from reports where schedule_id = $1 and period_end = $2", [
    scheduleId,
    end,
  ]);
  const r = existing ?? (await app.db.tx((sql) => generateReport(sql, s.orgId, start, end, "schedule", scheduleId)));
  if (s.recipients.length)
    await sendMail(
      app,
      s.recipients,
      `${r.content.organization}: ${s.frequency} attack surface report`,
      `Posture: ${r.content.posture ?? "not scored"}\nOpened: ${r.content.opened}\nResolved: ${r.content.resolved}\n\n${app.config.AEGIS_PUBLIC_URL}/reports/${r.id}`,
      {
        filename: `aegis-report-${day(end)}.html`,
        content: renderReport(r.content, start, end),
      },
    );
}
