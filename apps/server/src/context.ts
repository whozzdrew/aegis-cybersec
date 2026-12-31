import { loadSigningKey } from "@aegis/core";
import { PgBoss } from "pg-boss";
import { setAuditKey } from "./audit";
import type { Config } from "./config";
import { Db } from "./db";
import { Prober } from "./prober";

export const QUEUES = ["scan", "deliver", "report", "tick"] as const;

export interface App {
  config: Config;
  db: Db;
  prober: Prober;
  jobs: PgBoss;
  close: () => Promise<void>;
}

export async function createApp(config: Config, opts: { supervise: boolean }): Promise<App> {
  setAuditKey(config.AEGIS_SECRET_KEY);
  const db = new Db(config.DATABASE_URL);
  const jobs = new PgBoss({
    connectionString: config.DATABASE_URL,
    max: 4,
    supervise: opts.supervise,
    schedule: opts.supervise,
  });
  jobs.on("error", (e) => console.error("job queue:", e.message));
  await jobs.start();
  for (const q of QUEUES) await jobs.createQueue(q);
  return {
    config,
    db,
    jobs,
    prober: new Prober(
      config.AEGIS_PROBER_URL,
      loadSigningKey(config.AEGIS_GRANT_PRIVATE_KEY),
      config.AEGIS_ACTIVE_CHECKS,
      config.AEGIS_PORT_SCAN,
      config.AEGIS_CRAWL_ENABLED,
    ),
    close: async () => {
      await jobs.stop({ graceful: true, timeout: 20_000 });
      await db.close();
    },
  };
}
