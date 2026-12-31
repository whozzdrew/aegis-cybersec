import type { Severity } from "./types";

/** A coarse three-bucket view on top of the per-finding priority score. */
export type Tier = "urgent" | "high" | "later";
export const TIERS: Tier[] = ["urgent", "high", "later"];

// Exploitable and confirmed by direct observation: an attacker reaches these first.
const URGENT = new Set(["active.env", "active.git", "active.backup", "active.wp-config", "dns.takeover"]);
// Serious, but conditional, config-level, or based on a version banner rather than a confirmed exploit.
const HIGH = new Set([
  "active.actuator",
  "active.phpinfo",
  "active.server-status",
  "software.known-vuln",
  "tls.expiry",
  "tls.hostname",
  "tls.untrusted",
  "http.cleartext",
  "dns.dangling",
]);

/** Which bucket a finding sits in. Urgency is a property of the rule, not just its severity. */
export function tierOf(ruleId: string, severity: Severity): Tier {
  if (URGENT.has(ruleId)) return "urgent";
  // A known-exploited (KEV) match comes through as critical; confirm the version, but surface it.
  if (ruleId === "software.known-vuln" && severity === "critical") return "urgent";
  if (HIGH.has(ruleId)) return "high";
  if (severity === "critical" || severity === "high") return "high";
  return "later";
}

export interface TierItem {
  ruleId: string;
  severity: Severity;
  title: string;
  hostname: string;
}

export interface Summary {
  counts: Record<Tier, number>;
  headline: string;
  lines: string[];
}

/**
 * A plain-language summary of a scan's open findings, grouped by urgency.
 * Deterministic and offline: it is assembled from the findings, not generated
 * by a model, so the same findings always produce the same words.
 */
export function summarize(items: TierItem[]): Summary {
  const counts: Record<Tier, number> = { urgent: 0, high: 0, later: 0 };
  const byTier: Record<Tier, TierItem[]> = { urgent: [], high: [], later: [] };
  for (const it of items) {
    const t = tierOf(it.ruleId, it.severity);
    counts[t]++;
    byTier[t].push(it);
  }
  const n = items.length;
  let headline: string;
  if (n === 0) headline = "Every check that ran passed. Nothing is open right now.";
  else if (counts.urgent > 0)
    headline = `${counts.urgent} ${counts.urgent === 1 ? "issue an attacker would hit first" : "issues an attacker would hit first"}. Fix ${counts.urgent === 1 ? "it" : "these"} today.`;
  else if (counts.high > 0)
    headline = `No urgent exposures. ${counts.high} ${counts.high === 1 ? "finding needs" : "findings need"} attention soon.`;
  else headline = `${counts.later} hardening ${counts.later === 1 ? "item" : "items"}, nothing urgent.`;

  const lines: string[] = [];
  for (const t of TIERS) {
    for (const it of byTier[t].slice(0, 5)) lines.push(`[${t}] ${it.title} — ${it.hostname}`);
  }
  return { counts, headline, lines };
}
