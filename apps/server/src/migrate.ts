import { Db, migrate } from "./db";

if (!process.env.DATABASE_URL) throw new Error("DATABASE_URL is required");
const db = new Db(process.env.DATABASE_URL);
await migrate(db, console.log);
await db.close();
console.log("database is up to date");
