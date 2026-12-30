import { randomUUID } from "node:crypto";
import { SEVERITIES } from "@aegis/core";
import { z } from "zod";
import { audit, verifyAudit } from "../audit";
import type { App } from "../context";
import { randomToken, seal } from "../crypto";
import { HttpError, notFound, type Router } from "../http";
import { type ChannelConfig, sendTest } from "../notify";
import { generateReport, type ReportContent, renderReport } from "../reports";

const org = z.object({ org: z.uuid() });
const byId = org.extend({ id: z.uuid() });
const url = z.url({ protocol: /^https?$/, error: "Enter an http(s) URL." }).max(2000);
const emails = z.array(z.email("Enter valid email addresses.")).max(20);

export function operationRoutes(r: Router, app: App) {
  const { db, config } = app;
  const needMail = () => {
    if (!config.SMTP_URL)
      throw new HttpError(
        409,
        "email_not_configured",
        "Email is not configured on this server. Set SMTP_URL and restart.",
      );
  };

  r.add("GET", "/orgs/:org/channels", {
    auth: "admin",
    tag: "Notifications",
    summary: "List notification channels and recent deliveries",
    params: org,
    handler: async (c) => ({
      channels: await db.all(
        "select id, name, kind, hint, min_severity, include_changes, enabled, created_at from channels where org_id = $1 order by created_at",
        [c.orgId],
      ),
      deliveries: await db.all(
        "select d.id, d.subject, d.status, d.attempts, d.error, d.created_at, d.delivered_at, c.name as channel from deliveries d join channels c on c.id = d.channel_id where d.org_id = $1 order by d.created_at desc limit 20",
        [c.orgId],
      ),
    }),
  });

  r.add("POST", "/orgs/:org/channels", {
    auth: "admin",
    tag: "Notifications",
    summary: "Add a channel. A webhook's signing secret is shown once.",
    params: org,
    body: z.intersection(
      z.object({
        name: z.string().trim().min(1, "Enter a name.").max(100),
        minSeverity: z.enum(SEVERITIES).default("medium"),
        includeChanges: z.boolean().default(true),
      }),
      z.discriminatedUnion("kind", [
        z.object({ kind: z.literal("webhook"), url }),
        z.object({ kind: z.literal("slack"), url }),
        z.object({ kind: z.literal("email"), to: emails.min(1, "Enter at least one address.") }),
      ]),
    ),
    handler: async (c) => {
      const b = c.body;
      if (b.kind === "email") needMail();
      const id = randomUUID();
      const secret = b.kind === "webhook" ? randomToken() : null;
      const cfg: ChannelConfig =
        b.kind === "email"
          ? { kind: "email", to: b.to }
          : b.kind === "slack"
            ? { kind: "slack", url: b.url }
            : { kind: "webhook", url: b.url, secret: secret as string };
      // Webhook URLs often contain a credential, so only the host is ever shown again.
      const hint = b.kind === "email" ? b.to.join(", ") : new URL(b.url).host;
      await db.tx(async (sql) => {
        await sql.run(
          "insert into channels (id, org_id, name, kind, config_enc, hint, min_severity, include_changes) values ($1,$2,$3,$4,$5,$6,$7,$8)",
          [id, c.orgId, b.name, b.kind, seal(config.AEGIS_SECRET_KEY, cfg, id), hint, b.minSeverity, b.includeChanges],
        );
        await audit(sql, c.orgId, c.actor, "channel.added", b.name, { kind: b.kind, to: hint });
      });
      return { id, secret };
    },
  });

  r.add("PATCH", "/orgs/:org/channels/:id", {
    auth: "admin",
    tag: "Notifications",
    summary: "Change what a channel receives",
    params: byId,
    body: z.object({
      minSeverity: z.enum(SEVERITIES).optional(),
      includeChanges: z.boolean().optional(),
      enabled: z.boolean().optional(),
    }),
    handler: async (c) =>
      db.tx(async (sql) => {
        const b = c.body;
        const ch = await sql.one(
          "update channels set min_severity = coalesce($3, min_severity), include_changes = coalesce($4, include_changes), enabled = coalesce($5, enabled) where id = $1 and org_id = $2 returning name",
          [c.params.id, c.orgId, b.minSeverity ?? null, b.includeChanges ?? null, b.enabled ?? null],
        );
        if (!ch) throw notFound("The channel");
        await audit(sql, c.orgId, c.actor, "channel.updated", ch.name, b);
      }),
  });

  r.add("DELETE", "/orgs/:org/channels/:id", {
    auth: "admin",
    tag: "Notifications",
    summary: "Remove a channel",
    params: byId,
    handler: async (c) =>
      db.tx(async (sql) => {
        const ch = await sql.one("delete from channels where id = $1 and org_id = $2 returning name", [
          c.params.id,
          c.orgId,
        ]);
        if (!ch) throw notFound("The channel");
        await audit(sql, c.orgId, c.actor, "channel.removed", ch.name);
      }),
  });

  r.add("POST", "/orgs/:org/channels/:id/test", {
    auth: "admin",
    tag: "Notifications",
    summary: "Send a test notification",
    params: byId,
    limit: { max: 10, timeWindow: "5 minutes" },
    handler: async (c) => {
      const ch = await db.one<{ id: string; orgId: string }>(
        "select id, org_id from channels where id = $1 and org_id = $2",
        [c.params.id, c.orgId],
      );
      if (!ch) throw notFound("The channel");
      return { deliveryId: await sendTest(app, ch) };
    },
  });

  r.add("GET", "/orgs/:org/reports", {
    auth: "viewer",
    tag: "Reports",
    summary: "List reports and schedules",
    params: org,
    handler: async (c) => ({
      reports: await db.all(
        "select id, period_start, period_end, created_by, created_at, content->'posture' as posture, content->'opened' as opened, content->'resolved' as resolved from reports where org_id = $1 order by created_at desc limit 100",
        [c.orgId],
      ),
      schedules: await db.all(
        "select id, frequency, hour, weekday, timezone, recipients, next_run_at from report_schedules where org_id = $1 order by created_at",
        [c.orgId],
      ),
    }),
  });

  r.add("POST", "/orgs/:org/reports", {
    auth: "analyst",
    tag: "Reports",
    summary: "Generate a report for the last N days",
    params: org,
    body: z.object({ days: z.number().int().min(1).max(366).default(30) }),
    handler: async (c) => {
      const end = new Date();
      return db.tx(async (sql) => {
        const rep = await generateReport(
          sql,
          c.orgId,
          new Date(end.getTime() - c.body.days * 86_400_000),
          end,
          c.actor.label,
        );
        await audit(sql, c.orgId, c.actor, "report.generated", `${c.body.days} days`, { report: rep.id });
        return { id: rep.id };
      });
    },
  });

  const getReport = async (orgId: string, id: string) => {
    const x = await db.one("select * from reports where id = $1 and org_id = $2", [id, orgId]);
    if (!x) throw notFound("The report");
    return x;
  };
  r.add("GET", "/orgs/:org/reports/:id", {
    auth: "viewer",
    tag: "Reports",
    summary: "One report as data",
    params: byId,
    handler: (c) => getReport(c.orgId, c.params.id),
  });
  r.add("GET", "/orgs/:org/reports/:id/html", {
    auth: "viewer",
    tag: "Reports",
    summary: "One report as a standalone HTML file",
    params: byId,
    handler: async (c) => {
      const x = await getReport(c.orgId, c.params.id);
      return c.reply
        .header(
          "content-disposition",
          `attachment; filename="aegis-report-${x.periodEnd.toISOString().slice(0, 10)}.html"`,
        )
        .type("text/html; charset=utf-8")
        .send(renderReport(x.content as ReportContent, x.periodStart, x.periodEnd));
    },
  });

  r.add("POST", "/orgs/:org/report-schedules", {
    auth: "admin",
    tag: "Reports",
    summary: "Schedule a recurring report",
    params: org,
    body: z.object({
      frequency: z.enum(["daily", "weekly", "monthly"]),
      hour: z.number().int().min(0).max(23),
      weekday: z.number().int().min(1).max(7).default(1),
      timezone: z
        .string()
        .refine((t) => Intl.supportedValuesOf("timeZone").includes(t) || t === "UTC", "Unknown time zone."),
      recipients: emails.default([]),
    }),
    handler: async (c) => {
      const b = c.body;
      if (b.recipients.length) needMail();
      return db.tx(async (sql) => {
        const s = await sql.one(
          "insert into report_schedules (org_id, frequency, hour, weekday, timezone, recipients, next_run_at) values ($1,$2,$3,$4,$5,$6, next_report_run($2,$3,$4,$5,now())) returning id, next_run_at",
          [c.orgId, b.frequency, b.hour, b.weekday, b.timezone, b.recipients],
        );
        await audit(sql, c.orgId, c.actor, "report.scheduled", b.frequency, b);
        return s;
      });
    },
  });

  r.add("DELETE", "/orgs/:org/report-schedules/:id", {
    auth: "admin",
    tag: "Reports",
    summary: "Remove a report schedule",
    params: byId,
    handler: async (c) =>
      db.tx(async (sql) => {
        const s = await sql.one("delete from report_schedules where id = $1 and org_id = $2 returning frequency", [
          c.params.id,
          c.orgId,
        ]);
        if (!s) throw notFound("The schedule");
        await audit(sql, c.orgId, c.actor, "report.unscheduled", s.frequency);
      }),
  });

  r.add("GET", "/orgs/:org/audit", {
    auth: "admin",
    tag: "Audit",
    summary: "Read the audit log",
    params: org,
    query: z.object({
      limit: z.coerce.number().int().min(1).max(500).default(50),
      before: z.coerce.number().int().optional(),
    }),
    handler: async (c) => ({
      total: (await db.one("select count(*)::int as n from audit_log where org_id = $1", [c.orgId]))?.n,
      items: await db.all(
        "select seq, at, actor, action, target, detail, ip, hash from audit_log where org_id = $1 and ($2::int is null or seq < $2) order by seq desc limit $3",
        [c.orgId, c.query.before ?? null, c.query.limit],
      ),
    }),
  });
  r.add("GET", "/orgs/:org/audit/verify", {
    auth: "admin",
    tag: "Audit",
    summary: "Recompute the audit hash chain",
    params: org,
    handler: (c) => verifyAudit(db, c.orgId),
  });
}
