import { createHash } from "node:crypto";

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

/** Each entry commits to the one before it, so edits and deletions are detectable. */
export const auditHash = (prev: string, e: AuditEntry) =>
  createHash("sha256")
    .update(prev)
    .update(canonicalJson([e.seq, e.at, e.actor, e.action, e.target, e.detail, e.ip]))
    .digest("hex");

export type ChainResult = { ok: true; entries: number; head: string } | { ok: false; entries: number; brokenAt: number };

export function verifyChain(rows: Iterable<AuditEntry & { prevHash: string; hash: string }>): ChainResult {
  let prev = AUDIT_GENESIS;
  let n = 0;
  for (const r of rows) {
    if (r.seq !== n + 1 || r.prevHash !== prev || auditHash(prev, r) !== r.hash)
      return { ok: false, entries: n, brokenAt: n + 1 };
    prev = r.hash;
    n++;
  }
  return { ok: true, entries: n, head: prev };
}
