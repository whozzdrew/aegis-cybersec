import { createHmac } from "node:crypto";

/** JSON with sorted keys, so a hash does not depend on property order. */
export function canonicalJson(v: unknown): string {
  if (v === null || typeof v !== "object") return JSON.stringify(v) ?? "null";
  if (Array.isArray(v)) return `[${v.map(canonicalJson).join(",")}]`;
  const o = v as Record<string, unknown>;
  return `{${Object.keys(o)
    .filter((k) => o[k] !== undefined)
    .sort()
    .map((k) => `${JSON.stringify(k)}:${canonicalJson(o[k])}`)
    .join(",")}}`;
}

export interface AuditEntry {
  seq: number;
  at: string;
  actor: string;
  action: string;
  target: string;
  detail: Record<string, unknown>;
  ip: string | null;
}

export const AUDIT_GENESIS = "0".repeat(64);

/**
 * Each entry commits to the one before it. The key lives outside the database,
 * so database access alone is not enough to forge a consistent chain. Removing
 * the newest entries leaves a valid shorter chain: compare against a head hash
 * stored elsewhere to notice that.
 */
export const auditHash = (key: string, org: string, prev: string, e: AuditEntry) =>
  createHmac("sha256", key)
    .update(canonicalJson([org, prev, e.seq, e.at, e.actor, e.action, e.target, e.detail, e.ip]))
    .digest("hex");

export type ChainResult =
  { ok: true; entries: number; head: string } | { ok: false; entries: number; brokenAt: number };

export function verifyChain(
  key: string,
  org: string,
  rows: Iterable<AuditEntry & { prevHash: string; hash: string }>,
): ChainResult {
  let prev = AUDIT_GENESIS;
  let n = 0;
  for (const r of rows) {
    if (r.seq !== n + 1 || r.prevHash !== prev || auditHash(key, org, prev, r) !== r.hash)
      return { ok: false, entries: n, brokenAt: n + 1 };
    prev = r.hash;
    n++;
  }
  return { ok: true, entries: n, head: prev };
}
