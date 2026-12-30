import { readdir, readFile } from "node:fs/promises";
import pg from "pg";

export type Row = Record<string, any>;

const camel = (s: string) => s.replace(/_([a-z])/g, (_, c: string) => c.toUpperCase());
const camelRow = (r: Row) => Object.fromEntries(Object.entries(r).map(([k, v]) => [camel(k), v]));

/** Thin wrapper: parameterised SQL in, camelCase rows out. */
export class Sql {
  constructor(private readonly c: pg.Pool | pg.PoolClient) {}
  async all<T = Row>(text: string, params: unknown[] = []): Promise<T[]> {
    return (await this.c.query(text, params)).rows.map(camelRow) as T[];
  }
  async one<T = Row>(text: string, params: unknown[] = []): Promise<T | null> {
    return (await this.all<T>(text, params))[0] ?? null;
  }
  async run(text: string, params: unknown[] = []): Promise<number> {
    return (await this.c.query(text, params)).rowCount ?? 0;
  }
}

export class Db extends Sql {
  readonly pool: pg.Pool;
  constructor(url: string) {
    const pool = new pg.Pool({ connectionString: url, max: 10 });
    super(pool);
    this.pool = pool;
    pool.on("error", (e) => console.error("idle database connection failed:", e.message));
  }
  async tx<T>(f: (sql: Sql) => Promise<T>): Promise<T> {
    const c = await this.pool.connect();
    try {
      await c.query("begin");
      const out = await f(new Sql(c));
      await c.query("commit");
      return out;
    } catch (e) {
      await c.query("rollback").catch(() => {});
      throw e;
    } finally {
      c.release();
    }
  }
  close = () => this.pool.end();
}

export async function migrate(db: Db, log: (m: string) => void = () => {}) {
  const dir = new URL("../migrations/", import.meta.url);
  const files = (await readdir(dir)).filter((f) => f.endsWith(".sql")).sort();
  await db.tx(async (sql) => {
    await sql.run("select pg_advisory_xact_lock(4217001)");
    await sql.run(
      "create table if not exists schema_migrations (name text primary key, at timestamptz not null default now())",
    );
    const done = new Set((await sql.all("select name from schema_migrations")).map((r) => r.name));
    for (const f of files.filter((f) => !done.has(f))) {
      await sql.run(await readFile(new URL(f, dir), "utf8"));
      await sql.run("insert into schema_migrations (name) values ($1)", [f]);
      log(`applied ${f}`);
    }
  });
}
