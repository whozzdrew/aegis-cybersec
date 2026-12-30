import { createHmac } from "node:crypto";
import { AUDIT_GENESIS, type AuditEntry, auditHash, type ChainResult, verifyChain } from "@aegis/core";
import type { Db, Sql } from "./db";

let key: string | null = null;
/** Set once at startup. Derived, so the audit chain and settings encryption never share a key. */
export const setAuditKey = (secret: string) => {
  key = createHmac("sha256", Buffer.from(secret, "base64")).update("aegis audit chain v1").digest("hex");
};
const auditKey = () => {
  if (!key) throw new Error("audit key is not set");
  return key;
};

export interface Actor {
  label: string; // "ana@example.com", "token:ci" or "system"
  ip: string | null;
}
export const SYSTEM: Actor = { label: "system", ip: null };

/** Appends to the organization's hash chain. Call inside the transaction that makes the change. */
export async function audit(
  sql: Sql,
  orgId: string,
  actor: Actor,
  action: string,
  target: string,
  detail: Record<string, unknown> = {},
) {
  await sql.run("select pg_advisory_xact_lock(hashtextextended('audit:' || $1, 0))", [orgId]);
  const last = await sql.one("select seq, hash from audit_log where org_id = $1 order by seq desc limit 1", [orgId]);
  const prev = last?.hash ?? AUDIT_GENESIS;
  // Round-trip through JSON so what is hashed is exactly what jsonb gives back.
  const clean = JSON.parse(JSON.stringify(detail));
  const e: AuditEntry = {
    seq: (last?.seq ?? 0) + 1,
    at: new Date().toISOString(),
    actor: actor.label,
    action,
    target,
    detail: clean,
    ip: actor.ip,
  };
  await sql.run(
    "insert into audit_log (org_id, seq, at, actor, action, target, detail, ip, prev_hash, hash) values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
    [
      orgId,
      e.seq,
      e.at,
      e.actor,
      e.action,
      e.target,
      JSON.stringify(e.detail),
      e.ip,
      prev,
      auditHash(auditKey(), orgId, prev, e),
    ],
  );
}

export async function verifyAudit(db: Db, orgId: string): Promise<ChainResult> {
  const rows = await db.all(
    "select seq, at, actor, action, target, detail, ip, prev_hash, hash from audit_log where org_id = $1 order by seq",
    [orgId],
  );
  return verifyChain(
    auditKey(),
    orgId,
    rows.map((r) => ({ ...r, at: r.at.toISOString() })) as (AuditEntry & { prevHash: string; hash: string })[],
  );
}
