import type { Criticality, Severity } from "./types";

/** One line of the sum shown to the user. */
export interface RiskStep {
  label: string;
  delta: number;
}

export interface Risk {
  score: number;
  steps: RiskStep[];
}

const BASE: Record<Severity, number> = { critical: 85, high: 65, medium: 40, low: 18, info: 5 };
const ASSET: Record<Criticality, number> = { critical: 1.25, high: 1.12, normal: 1, low: 0.75 };

/**
 * Priority is a plain sum that can be checked by hand. There is no model and no
 * hidden weighting: if the steps do not add up to the score, that is a bug.
 */
export function scoreFinding(input: {
  severity: Severity;
  criticality: Criticality;
  ageDays: number;
  regressed: boolean;
}): Risk {
  const base = BASE[input.severity];
  const steps: RiskStep[] = [{ label: `${cap(input.severity)} severity`, delta: base }];

  const asset = Math.round(base * ASSET[input.criticality]) - base;
  if (asset !== 0) steps.push({ label: `${cap(input.criticality)}-criticality asset`, delta: asset });

  // Informational findings do not become urgent by getting old.
  if (input.severity !== "info") {
    const age = input.ageDays >= 90 ? 6 : input.ageDays >= 30 ? 3 : 0;
    if (age) steps.push({ label: `Open for ${Math.floor(input.ageDays)} days`, delta: age });
    if (input.regressed) steps.push({ label: "Came back after being fixed", delta: 5 });
  }

  const sum = steps.reduce((n, s) => n + s.delta, 0);
  if (sum > 100) steps.push({ label: "Capped at 100", delta: 100 - sum });
  return { score: Math.min(100, sum), steps };
}

const WEIGHT: Record<Criticality, number> = { critical: 3, high: 2, normal: 1, low: 0.5 };

/**
 * Posture is the weighted mean, across scanned assets, of 100 minus the worst
 * open finding on each. With nothing scanned there is no score, not a perfect one.
 */
export function posture(assets: { criticality: Criticality; worst: number }[]): number | null {
  if (assets.length === 0) return null;
  let sum = 0;
  let weight = 0;
  for (const a of assets) {
    sum += WEIGHT[a.criticality] * (100 - a.worst);
    weight += WEIGHT[a.criticality];
  }
  return Math.round(sum / weight);
}

const cap = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);
