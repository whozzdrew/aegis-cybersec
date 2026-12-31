import { createHmac } from "node:crypto";
import { createServer, type Socket } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  addVerified,
  all,
  type Client,
  CONTROL,
  type Json,
  ORIGIN,
  ROOT,
  SMTP_PORT,
  type Stack,
  scan,
  setup,
  sleep,
  startStack,
  until,
} from "./harness";

/** Just enough SMTP to receive what nodemailer sends. */
async function smtpSink(port: number) {
  const mail: { from: string; to: string[]; data: string }[] = [];
  const open = new Set<Socket>();
  const server = createServer((s) => {
    open.add(s.on("close", () => open.delete(s)));
    let buf = "";
    let data: string[] | null = null;
    let m = { from: "", to: [] as string[], data: "" };
    s.write("220 sink\r\n");
    s.on("data", (d) => {
      buf += d.toString("latin1");
      for (let i = buf.indexOf("\r\n"); i >= 0; i = buf.indexOf("\r\n")) {
        const line = buf.slice(0, i);
        buf = buf.slice(i + 2);
        if (data) {
          if (line !== ".") {
            data.push(line.replace(/^\.\./, "."));
            continue;
          }
          mail.push({ ...m, data: data.join("\r\n") });
          data = null;
          m = { from: "", to: [], data: "" };
        } else if (/^DATA/i.test(line)) {
          data = [];
          s.write("354 go on\r\n");
          continue;
        } else if (/^MAIL FROM:/i.test(line)) m.from = /<(.*?)>/.exec(line)?.[1] ?? "";
        else if (/^RCPT TO:/i.test(line)) m.to.push(/<(.*?)>/.exec(line)?.[1] ?? "");
        else if (/^QUIT/i.test(line)) {
          s.end("221 bye\r\n");
          return;
        }
        s.write("250 ok\r\n");
      }
    });
  });
  await new Promise<void>((ok, no) => server.once("error", no).listen(port, "127.0.0.1", ok));
  return {
    mail,
    stop: () => {
      for (const s of open) s.destroy();
      return new Promise((r) => server.close(r));
    },
  };
}

let s: Stack;
let smtp: Awaited<ReturnType<typeof smtpSink>>;
let c: Client;
let org: string;
let domain: string;

beforeAll(async () => {
  smtp = await smtpSink(SMTP_PORT);
  s = await startStack({
    AEGIS_ACTIVE_CHECKS: "false",
    AEGIS_PORT_SCAN: "false",
    AEGIS_CRAWL_ENABLED: "false",
    SMTP_URL: `smtp://127.0.0.1:${SMTP_PORT}`,
    SMTP_FROM: "Aegis <aegis@example.com>",
  });
  ({ owner: c, org } = await setup());
  domain = await addVerified(s, c, org);
});
afterAll(async () => {
  await s?.stop();
  await smtp?.stop();
});

const delivery = (id: string) =>
  until("the delivery", async () =>
    (await c.ok("GET", `${org}/channels`)).deliveries.find((d: Json) => d.id === id && d.status !== "pending"),
  );
const addHook = (url: string, extra: Json = {}) =>
  c.ok("POST", `${org}/channels`, { kind: "webhook", name: url, url, ...extra });

describe("webhooks", () => {
  it("refuses to call internal addresses", async () => {
    for (const url of [
      `${CONTROL}/hook`,
      `http://localhost:${new URL(CONTROL).port}/hook`,
      "http://[::ffff:127.0.0.1]:9/",
      "http://169.254.169.254/latest",
    ]) {
      const { id } = await addHook(url);
      const d = await delivery((await c.ok("POST", `${org}/channels/${id}/test`)).deliveryId);
      expect(d, url).toMatchObject({ status: "failed", error: expect.stringContaining("private or reserved") });
      await c.ok("DELETE", `${org}/channels/${id}`);
    }
    expect(s.lab.webhooks).toEqual([]);
  });

  it("delivers signed messages where allowed, one per scan", async () => {
    await s.reconfigure({ AEGIS_WEBHOOK_ALLOW_CIDRS: "127.0.0.0/8" });
    const { id, secret } = await addHook(`${CONTROL}/hook`, { minSeverity: "high" });
    const listed = JSON.stringify(await c.ok("GET", `${org}/channels`));
    expect(listed).not.toContain(secret);
    expect(listed).not.toContain('/hook","hint'); // the name is ours; the stored URL is reduced to its host
    expect(await delivery((await c.ok("POST", `${org}/channels/${id}/test`)).deliveryId)).toMatchObject({
      status: "delivered",
      attempts: 1,
      error: null,
    });

    const x = await scan(c, org, domain);
    await until("the scan's message", () => s.lab.webhooks.length >= 2);
    const [test, found] = s.lab.webhooks.map((w) => {
      const [, t, v1] = /^t=(\d+),v1=([0-9a-f]{64})$/.exec(String(w.headers["x-aegis-signature"])) ?? [];
      expect(v1).toBe(createHmac("sha256", secret).update(`${t}.${w.body}`).digest("hex"));
      expect(Math.abs(Date.now() / 1000 - Number(t))).toBeLessThan(120);
      return JSON.parse(w.body);
    });
    expect(test.event).toBe("test");
    expect(found).toMatchObject({
      event: "scan.findings",
      title: `${ROOT}: 5 findings`,
      link: `${ORIGIN}/scans/${x.id}`,
    });
    // orders-eu now also discloses a version with a known vulnerability, and
    // legacy three of them, so the digest leads with the critical one.
    expect(found.lines.map((l: Json) => l.severity)).toEqual(["critical", "high", "high", "high", "high"]);
    await scan(c, org, domain);
    await sleep(3500);
    expect(s.lab.webhooks.length).toBe(2); // nothing new, so nothing sent
  });
});

describe("reports", () => {
  it("summarises the period and renders as a safe standalone page", async () => {
    const { id } = await c.ok("POST", `${org}/reports`, { days: 7 });
    const { content } = await c.ok("GET", `${org}/reports/${id}`);
    expect(content).toMatchObject({
      assets: 12,
      unassessed: 0,
      opened: 30,
      resolved: 0,
      severity: { high: 4 },
      scans: { completed: 2, failed: 0 },
    });
    expect(content.expiring.map((e: Json) => e.hostname)).toEqual([`legacy.${ROOT}`, `api.${ROOT}`]);
    const scans = (await c.ok("GET", `${org}/scans`)).items;
    expect(content.scans.requests).toBe(scans.reduce((n: number, x: Json) => n + x.stats.requests, 0));

    const res = await c.raw("GET", `/api/v1${org}/reports/${id}/html`);
    expect(res.headers.get("content-type")).toBe("text/html; charset=utf-8");
    expect(res.headers.get("content-disposition")).toMatch(
      /^attachment; filename="aegis-report-\d{4}-\d\d-\d\d\.html"$/,
    );
    const html = await res.text();
    expect(html).toContain("Lab &#38; Sons &#60;b&#62; attack surface report");
    expect(html).not.toMatch(/<script|<b>\s*attack|https?:\/\/(?!localhost)/);
    expect(html).toContain("CNAME points to a name that does not exist");
  });

  it("leaves excluded assets out", async () => {
    await c.ok("PATCH", `${org}/domains/${domain}`, { exclude: [`legacy.${ROOT}`] });
    const { content } = await c.ok("GET", `${org}/reports/${(await c.ok("POST", `${org}/reports`, { days: 7 })).id}`);
    expect(content).toMatchObject({ assets: 11, opened: 21, severity: { high: 2 } });
    expect(JSON.stringify(content)).not.toContain("legacy.");
    await c.ok("PATCH", `${org}/domains/${domain}`, { exclude: [] });
  });

  it("emails a scheduled report once per period", async () => {
    expect(
      (await c.call("POST", `${org}/report-schedules`, { frequency: "daily", hour: 7, timezone: "Mars/Olympus" }))
        .status,
    ).toBe(400);
    const { id, nextRunAt } = await c.ok("POST", `${org}/report-schedules`, {
      frequency: "monthly",
      hour: 0,
      timezone: "Asia/Tokyo",
      recipients: ["ciso@example.com", "ops@example.com"],
    });
    expect(new Date(nextRunAt).getTime()).toBeGreaterThan(Date.now());
    // Midnight on 1 May in Tokyo is still 30 April in UTC; the period must be the whole of April there.
    await s.db.query("update report_schedules set next_run_at = '2026-04-30T15:00:00Z' where id = $1", [id]);
    await s.tick();
    await until("the email", () => smtp.mail.length > 0);
    await s.tick();
    await sleep(4000);
    expect(smtp.mail.length).toBe(1);
    const m = smtp.mail[0]!;
    expect(m).toMatchObject({ from: "aegis@example.com", to: ["ciso@example.com", "ops@example.com"] });
    const attachment = Buffer.from(
      /filename=aegis-report-2026-04-30\.html[\s\S]*?\r\n\r\n([\s\S]*?)\r\n--/.exec(m.data)?.[1] ?? "",
      "base64",
    ).toString("utf8");
    expect(attachment).toContain("attack surface report</h1>");
    const { reports, schedules } = await c.ok("GET", `${org}/reports`);
    expect(reports.find((r: Json) => r.createdBy === "schedule")).toMatchObject({
      periodStart: "2026-03-31T15:00:00.000Z",
      periodEnd: "2026-04-30T15:00:00.000Z",
    });
    expect(new Date(schedules[0].nextRunAt).getTime()).toBeGreaterThan(Date.now());
  });

  it("emails findings", async () => {
    await c.ok("POST", `${org}/channels`, {
      kind: "email",
      name: "Ops",
      to: ["ops@example.com"],
      includeChanges: true,
      minSeverity: "critical",
    });
    s.lab.setDns(ROOT, "MX", [{ preference: 5, exchange: `mail.${ROOT}` }]);
    await scan(c, org, domain);
    const m = await until("the email", () => smtp.mail[1]);
    expect(m.data).toContain(`Subject: ${ROOT}: 1 important change`);
    expect(m.data).toContain(`Changed: Mail servers changed on ${ROOT}`);
    expect(await all(c, `${org}/changes?significance=important`)).toHaveLength(1);
  });
});
