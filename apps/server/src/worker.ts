import { loadConfig } from "./config";
import { type App, createApp } from "./context";
import { deliver } from "./notify";
import type { DomainRow } from "./prober";
import { runScheduledReport } from "./reports";
import { enqueueScan, requestScan, runScan, ScanConflict } from "./scan";

export async function tick(app: App) {
  const { db, config } = app;
  // A worker that died mid-scan leaves a stale heartbeat behind.
  await db.run(
    "update scans set status = 'failed', finished_at = now(), error = 'The worker stopped before the scan finished.' where status = 'running' and heartbeat_at < now() - interval '2 minutes'",
  );
  await db.run(
    "update scans set status = 'failed', finished_at = now(), error = 'No worker picked up the scan within an hour.' where status = 'queued' and created_at < now() - interval '1 hour'",
  );

  for (const d of await db.all<DomainRow>(
    "select d.* from domains d join organizations o on o.id = d.org_id where d.status = 'verified' and not d.paused and not o.paused and d.next_scan_at <= now() limit 50",
  ))
    try {
      await enqueueScan(app, await requestScan(db, d, "scheduled", "schedule"));
    } catch (e) {
      if (!(e instanceof ScanConflict)) throw e;
    }

  for (const s of await db.all("select id, next_run_at from report_schedules where next_run_at <= now() limit 50")) {
    const claimed = await db.run(
      "update report_schedules set next_run_at = next_report_run(frequency, hour, weekday, timezone, now()) where id = $1 and next_run_at = $2",
      [s.id, s.nextRunAt],
    );
    if (claimed)
      await app.jobs.send(
        "report",
        { id: s.id, dueAt: s.nextRunAt.toISOString() },
        { retryLimit: 4, retryDelay: 60, retryBackoff: true },
      );
  }

  await db.run(
    `with lapsed as (update findings set status = 'open', accepted_until = null where status = 'accepted' and accepted_until <= now() returning id, org_id)
     insert into finding_events (finding_id, org_id, kind, actor, note) select id, org_id, 'reopened', 'system', 'The risk acceptance expired.' from lapsed`,
  );
  await db.run("delete from sessions where expires_at < now()");
  await db.run("delete from receipts where at < now() - make_interval(days => $1)", [
    config.AEGIS_RECEIPT_RETENTION_DAYS,
  ]);
}

export async function startWorker(app: App) {
  await app.jobs.work<{ id: string }>("scan", { localConcurrency: 3, pollingIntervalSeconds: 1 }, async ([j]) => {
    if (j) await runScan(app, j.data.id);
  });
  await app.jobs.work<{ id: string }>("deliver", { localConcurrency: 2 }, async ([j]) => {
    if (j) await deliver(app, j.data.id);
  });
  await app.jobs.work<{ id: string; dueAt: string }>("report", async ([j]) => {
    if (j) await runScheduledReport(app, j.data.id, j.data.dueAt);
  });
  await app.jobs.work("tick", async () => tick(app));
  await app.jobs.schedule("tick", "* * * * *");
}

if (process.env.AEGIS_WORKER !== "embedded") {
  const app = await createApp(loadConfig(), { supervise: true });
  await startWorker(app);
  console.log("worker ready");
  for (const s of ["SIGINT", "SIGTERM"] as const) process.once(s, () => void app.close().then(() => process.exit(0)));
}
