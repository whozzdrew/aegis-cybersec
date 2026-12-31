import { keepPreviousData, type UseQueryOptions, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { createContext, useContext } from "react";

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
  ) {
    super(message);
  }
}

export async function api<T>(path: string, init: { method?: string; body?: unknown } = {}): Promise<T> {
  let res: Response;
  try {
    res = await fetch(`/api/v1${path}`, {
      method: init.method ?? "GET",
      headers: init.body === undefined ? undefined : { "content-type": "application/json" },
      body: init.body === undefined ? undefined : JSON.stringify(init.body),
    });
  } catch {
    throw new ApiError(0, "offline", "Could not reach the Aegis server. Check your connection and try again.");
  }
  if (res.status === 204) return undefined as T;
  const json = await res.json().catch(() => null);
  if (!res.ok)
    throw new ApiError(
      res.status,
      json?.error?.code ?? "error",
      json?.error?.message ?? `The server answered ${res.status}.`,
    );
  return json as T;
}

export type Role = "viewer" | "analyst" | "admin" | "owner";
export interface Org {
  id: string;
  name: string;
  paused: boolean;
  role: Role;
}
export interface Me {
  user: { id: string; email: string; name: string; mfaEnabled?: boolean };
  organizations: Org[];
}

export const OrgContext = createContext<{ org: Org; me: Me; switchTo: (id: string) => void } | null>(null);
const ORDER: Role[] = ["viewer", "analyst", "admin", "owner"];
export function useOrg() {
  const c = useContext(OrgContext);
  if (!c) throw new Error("useOrg outside an organization");
  return { ...c, can: (min: Role) => ORDER.indexOf(c.org.role) >= ORDER.indexOf(min) };
}

type Options<T> = { keep?: boolean; enabled?: boolean; refetchInterval?: UseQueryOptions<T>["refetchInterval"] };
/** Reads an organization resource. The key starts with the org id, so switching never shows another organization's data. */
export function useApi<T>(path: string, { keep, ...rest }: Options<T> = {}) {
  const { org } = useOrg();
  return useQuery<T>({
    queryKey: [org.id, path],
    queryFn: () => api<T>(`/orgs/${org.id}${path}`),
    ...(keep ? { placeholderData: keepPreviousData as never } : {}),
    ...rest,
  });
}

/** Writes to an organization resource, then refreshes everything on screen for that organization. */
export function useSend<V, T = unknown>(
  f: (v: V) => { path: string; method?: string; body?: unknown },
  onDone?: (r: T, v: V) => void,
) {
  const { org } = useOrg();
  const qc = useQueryClient();
  return useMutation<T, Error, V>({
    mutationFn: (v) => {
      const { path, method = "POST", body } = f(v);
      return api<T>(`/orgs/${org.id}${path}`, { method, body: body ?? (method === "DELETE" ? undefined : {}) });
    },
    onSuccess: async (r, v) => {
      onDone?.(r, v);
      await qc.invalidateQueries({ queryKey: [org.id] });
    },
  });
}

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export const LEVELS: Severity[] = ["critical", "high", "medium", "low", "info"];
export type Status = "open" | "acknowledged" | "accepted" | "resolved";
export type Criticality = "critical" | "high" | "normal" | "low";
export interface Page<T> {
  total: number;
  items: T[];
}
export interface FindingRow {
  id: string;
  ruleId: string;
  title: string;
  severity: Severity;
  status: Status;
  risk: number;
  regressed: boolean;
  openedAt: string;
  resolvedAt: string | null;
  acceptedUntil: string | null;
  unverifiedReason: string | null;
  assetId: string;
  hostname: string;
}
export type TriageTier = "urgent" | "high" | "later";
export const TIERS: TriageTier[] = ["urgent", "high", "later"];
export interface TriageItem {
  id: string;
  ruleId: string;
  title: string;
  severity: Severity;
  hostname: string;
  assetId: string;
  risk: number;
  tier: TriageTier;
}
export interface Triage {
  counts: Record<TriageTier, number>;
  urgent: TriageItem[];
  high: TriageItem[];
  later: TriageItem[];
}
export interface ScanSummary {
  counts: Record<TriageTier, number>;
  headline: string;
  lines: string[];
}
export interface ChangeRow {
  id: number;
  at: string;
  field: string;
  title: string;
  significance: "important" | "notable" | "routine";
  before: string | string[] | null;
  after: string | string[] | null;
  scanId: string | null;
  assetId: string;
  hostname: string;
}
export interface ScanStats {
  probed?: number;
  total?: number;
  newAssets?: number;
  changes?: number;
  requests?: number;
  failedHosts?: number;
  sources?: Record<string, { status: string; detail: string }>;
  warnings?: string[];
}
export interface ScanRow {
  id: string;
  root: string;
  status: "queued" | "running" | "completed" | "failed" | "cancelled";
  trigger: string;
  requestedBy: string;
  createdAt: string;
  startedAt: string | null;
  finishedAt: string | null;
  stats: ScanStats;
  error: string | null;
}
export const isActive = (s?: { status: string }) => s?.status === "queued" || s?.status === "running";
