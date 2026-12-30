import { z } from "zod";

const bool = (def: "true" | "false") => z.enum(["true", "false"]).default(def).transform((v) => v === "true");
const key32 = (name: string) =>
  z.string({ error: `${name} is required (run \`pnpm keygen\`)` }).refine((s) => Buffer.from(s, "base64").length === 32, `${name} must be 32 base64-encoded bytes (run \`pnpm keygen\`)`);

const Env = z.object({
  DATABASE_URL: z.string({ error: "DATABASE_URL is required" }).min(1),
  AEGIS_GRANT_PRIVATE_KEY: key32("AEGIS_GRANT_PRIVATE_KEY"),
  AEGIS_SECRET_KEY: key32("AEGIS_SECRET_KEY"),
  AEGIS_PUBLIC_URL: z.url().default("http://localhost:8080"),
  AEGIS_PROBER_URL: z.url().default("http://127.0.0.1:8090"),
  HOST: z.string().default("127.0.0.1"),
  PORT: z.coerce.number().int().default(8080),
  LOG_LEVEL: z.string().default("info"),
  AEGIS_TRUST_PROXY: bool("false"),
  AEGIS_WEB_DIR: z.string().optional(),
  // Certificate transparency lookups send the root domain to this third party.
  AEGIS_CT_ENABLED: bool("true"),
  AEGIS_CT_URL: z.url().default("https://crt.sh"),
  AEGIS_MAX_HOSTS_PER_SCAN: z.coerce.number().int().min(1).max(5000).default(500),
  AEGIS_PROOF_GRACE_HOURS: z.coerce.number().min(0).max(168).default(72),
  AEGIS_RECEIPT_RETENTION_DAYS: z.coerce.number().int().min(1).default(90),
  AEGIS_WEBHOOK_ALLOW_CIDRS: z.string().default(""),
  SMTP_URL: z.string().optional(),
  SMTP_FROM: z.string().default("Aegis <aegis@localhost>"),
});

export type Config = z.infer<typeof Env>;

export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
  const present = Object.fromEntries(Object.entries(env).filter(([, v]) => v !== ""));
  const r = Env.safeParse(present);
  if (!r.success) throw new Error(`Invalid configuration:\n${r.error.issues.map((i) => `  - ${i.message}`).join("\n")}`);
  return r.data;
}
