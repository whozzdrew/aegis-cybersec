import { createHmac } from "node:crypto";
import { SEVERITIES, type Severity } from "@aegis/core";
import nodemailer from "nodemailer";
import type { App } from "./context";
import { open } from "./crypto";
import { postJson } from "./outbound";
import type { DomainRow } from "./prober";

export type ChannelConfig =
  { kind: "webhook"; url: string; secret: string } | { kind: "slack"; url: string } | { kind: "email"; to: string[] };

export interface Message {
  event: "scan.findings" | "domain.lapsed" | "test";
  title: string;
  lines: { text: string; severity?: Severity }[];
  link: string;
}

const atLeast = (s: Severity, min: Severity) => SEVERITIES.indexOf(s) <= SEVERITIES.indexOf(min);

async function queue(app: App, channel: { id: string; orgId: string }, m: Message) {
  const row = await app.db.one(
    "insert into deliveries (channel_id, org_id, subject, payload) values ($1,$2,$3,$4) returning id",
    [channel.id, channel.orgId, m.title, JSON.stringify(m)],
  );
  await app.jobs.send("deliver", { id: row?.id }, { retryLimit: 4, retryDelay: 30, retryBackoff: true });
  return row?.id as string;
}

/** One message per scan, not one per finding. Nothing new means nothing sent. */
export async function notifyScan(app: App, orgId: string, scanId: string, root: string) {
  const channels = await app.db.all("select * from channels where org_id = $1 and enabled", [orgId]);
  if (!channels.length) return;
  const findings = await app.db.all(
    `select f.title, f.severity, a.hostname, e.kind from finding_events e join findings f on f.id = e.finding_id join assets a on a.id = f.asset_id
     where e.scan_id = $1 and e.kind in ('opened','reopened','escalated') order by f.risk desc, a.hostname`,
    [scanId],
  );
  const changes = await app.db.all(
    "select c.title, a.hostname from changes c join assets a on a.id = c.asset_id where c.scan_id = $1 and c.significance = 'important' order by a.hostname",
    [scanId],
  );
  const verb: Record<string, string> = { opened: "New", reopened: "Reopened", escalated: "Now more severe" };
  for (const c of channels) {
    const f = findings.filter((x) => atLeast(x.severity, c.minSeverity));
    const ch = c.includeChanges ? changes : [];
    if (!f.length && !ch.length) continue;
    const count = [
      f.length && `${f.length} ${f.length === 1 ? "finding" : "findings"}`,
      ch.length && `${ch.length} important ${ch.length === 1 ? "change" : "changes"}`,
    ]
      .filter(Boolean)
      .join(" and ");
    await queue(app, c as { id: string; orgId: string }, {
      event: "scan.findings",
      title: `${root}: ${count}`,
      lines: [
        ...f.map((x) => ({ text: `${verb[x.kind]}: ${x.title} on ${x.hostname}`, severity: x.severity as Severity })),
        ...ch.map((x) => ({ text: `Changed: ${x.title} on ${x.hostname}` })),
      ].slice(0, 50),
      link: `${app.config.AEGIS_PUBLIC_URL}/scans/${scanId}`,
    });
  }
}

export async function notifyLapse(app: App, d: DomainRow, reason: string) {
  for (const c of await app.db.all("select id, org_id from channels where org_id = $1 and enabled", [d.orgId]))
    await queue(app, c as { id: string; orgId: string }, {
      event: "domain.lapsed",
      title: `${d.root}: monitoring stopped, ownership could not be confirmed`,
      lines: [{ text: reason }],
      link: `${app.config.AEGIS_PUBLIC_URL}/domains/${d.id}`,
    });
}

export const sendTest = (app: App, c: { id: string; orgId: string }) =>
  queue(app, c, {
    event: "test",
    title: "Aegis test notification",
    lines: [{ text: "This channel is working." }],
    link: app.config.AEGIS_PUBLIC_URL,
  });

export async function deliver(app: App, id: string) {
  const d = await app.db.one(
    "select d.*, c.kind, c.config_enc from deliveries d join channels c on c.id = d.channel_id where d.id = $1 and d.status <> 'delivered'",
    [id],
  );
  if (!d) return;
  try {
    await send(
      app,
      open<ChannelConfig>(app.config.AEGIS_SECRET_KEY, d.configEnc, d.channelId),
      d.payload as Message,
      id,
    );
    await app.db.run(
      "update deliveries set status = 'delivered', attempts = attempts + 1, delivered_at = now(), error = null where id = $1",
      [id],
    );
  } catch (e) {
    const error = e instanceof Error ? e.message : String(e);
    await app.db.run("update deliveries set status = 'failed', attempts = attempts + 1, error = $2 where id = $1", [
      id,
      error.slice(0, 500),
    ]);
    throw e; // the queue retries with backoff
  }
}

const slackEscape = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

async function send(app: App, c: ChannelConfig, m: Message, deliveryId: string) {
  const allow = app.config.AEGIS_WEBHOOK_ALLOW_CIDRS;
  if (c.kind === "webhook") {
    const body = JSON.stringify({ ...m, deliveryId, sentAt: new Date().toISOString() });
    const t = Math.floor(Date.now() / 1000);
    const sig = createHmac("sha256", c.secret).update(`${t}.${body}`).digest("hex");
    return postJson(c.url, body, { "x-aegis-signature": `t=${t},v1=${sig}`, "x-aegis-event": m.event }, allow);
  }
  if (c.kind === "slack") {
    const text = [
      `*<${m.link}|${slackEscape(m.title)}>*`,
      ...m.lines.map((l) => `• ${l.severity ? `[${l.severity}] ` : ""}${slackEscape(l.text)}`),
    ].join("\n");
    return postJson(c.url, JSON.stringify({ text }), {}, allow);
  }
  await sendMail(
    app,
    c.to,
    m.title,
    [...m.lines.map((l) => `${l.severity ? `[${l.severity}] ` : ""}${l.text}`), "", m.link].join("\n"),
  );
}

export async function sendMail(
  app: App,
  to: string[],
  subject: string,
  text: string,
  attachment?: { filename: string; content: string },
) {
  if (!app.config.SMTP_URL) throw new Error("Email is not configured. Set SMTP_URL.");
  const t = nodemailer.createTransport(app.config.SMTP_URL);
  await t.sendMail({
    from: app.config.SMTP_FROM,
    to,
    subject: subject.replace(/[\r\n]/g, " "),
    text,
    attachments: attachment ? [{ ...attachment, contentType: "text/html" }] : [],
  });
}
