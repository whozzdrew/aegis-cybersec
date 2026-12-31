import { isIP } from "node:net";
import { z } from "zod";
import { addressAllowed } from "./outbound";

const bool = (def: "true" | "false") =>
  z
    .enum(["true", "false"])
    .default(def)
    .transform((v) => v === "true");
const key32 = (name: string) =>
  z
    .string({ error: `${name} is required (run \`pnpm keygen\`)` })
    .refine(
      (s) => Buffer.from(s, "base64").length === 32,
      `${name} must be 32 base64-encoded bytes (run \`pnpm keygen\`)`,
    );

/**
 * Who may set X-Forwarded-For: nobody, the last N hops, or proxies in these networks.
 * Fastify ignores plain hop counts because anyone who connects directly could fake
 * them, so a count applies only when the connection comes from a private address.
 */
const trustProxy = z
  .string()
  .default("")
  .transform((v, ctx): false | string[] | ((address: string, hop: number) => boolean) => {
    if (v === "" || v === "false" || v === "0") return false;
    if (/^\d{1,2}$/.test(v)) return (address, hop) => hop < Number(v) && (hop > 0 || !addressAllowed(address, ""));
    const nets = v.split(",").map((s) => s.trim());
    const ok = nets.every((n) => {
      const [ip = "", bits, extra] = n.split("/");
      return (
        extra === undefined &&
        isIP(ip) !== 0 &&
        (bits === undefined || (/^\d+$/.test(bits) && Number(bits) >= 1 && Number(bits) <= (isIP(ip) === 6 ? 128 : 32)))
      );
    });
    if (ok) return nets;
    ctx.addIssue({
      code: "custom",
      message:
        'AEGIS_TRUST_PROXY must be a number of proxy hops or a comma-separated list of proxy addresses or CIDRs. "true" is not accepted because it would let clients choose their own address.',
    });
    return z.NEVER;
  });

const Env = z.object({
  DATABASE_URL: z.string({ error: "DATABASE_URL is required" }).min(1),
  AEGIS_GRANT_PRIVATE_KEY: key32("AEGIS_GRANT_PRIVATE_KEY"),
  AEGIS_SECRET_KEY: key32("AEGIS_SECRET_KEY"),
  AEGIS_PUBLIC_URL: z.url().default("http://localhost:8080"),
  AEGIS_PROBER_URL: z.url().default("http://127.0.0.1:8090"),
  HOST: z.string().default("127.0.0.1"),
  PORT: z.coerce.number().int().default(8080),
  LOG_LEVEL: z.string().default("info"),
  AEGIS_TRUST_PROXY: trustProxy,
  AEGIS_WEB_DIR: z.string().optional(),
  // Certificate transparency lookups send the root domain to this third party.
  AEGIS_CT_ENABLED: bool("true"),
  AEGIS_CT_URL: z.url().default("https://crt.sh"),
  // Active, non-destructive exposure/CVE/takeover checks (the prober GETs a fixed,
  // compiled-in allowlist). On by default; set false to run passive scans only.
  AEGIS_ACTIVE_CHECKS: bool("true"),
  // Non-80/443 TCP port and banner checks against the compiled-in allowlist.
  AEGIS_PORT_SCAN: bool("true"),
  // Bounded same-origin GET crawl for passive DAST checks (forms, CORS, mixed content, leaks).
  AEGIS_CRAWL_ENABLED: bool("true"),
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
  if (!r.success)
    throw new Error(`Invalid configuration:\n${r.error.issues.map((i) => `  - ${i.message}`).join("\n")}`);
  return r.data;
}
