import { randomUUID, type KeyObject } from "node:crypto";
import { type DnsResult, type GrantClaims, type ProbeResult, type Receipt, signGrant } from "@aegis/core";

export interface DomainRow {
  id: string;
  orgId: string;
  root: string;
  status: "pending" | "verified" | "lapsed";
  challenge: string;
  method: "dns" | "http" | null;
  subdomains: boolean;
  exclude: string[];
  maxRps: number;
  intervalHours: number;
  paused: boolean;
  lastProofAt: Date | null;
}

export interface VerifyResult {
  outcome: "found" | "missing" | "error";
  detail: string;
  receipts: Receipt[];
}

export class Prober {
  constructor(private readonly url: string, private readonly key: KeyObject) {}

  private grant(d: DomainRow, scan: string, ops: GrantClaims["ops"], budget: number) {
    return signGrant(this.key, {
      gid: randomUUID(), scan, org: d.orgId, root: d.root, sub: d.subdomains, exclude: d.exclude, ops, rps: d.maxRps, budget,
    });
  }

  private async post<T>(path: string, body: unknown, signal?: AbortSignal): Promise<T> {
    let res: Response;
    try {
      res = await fetch(new URL(path, this.url), { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body), signal });
    } catch (e) {
      if (signal?.aborted) throw e;
      throw new Error("The prober is not reachable. Check that it is running and that AEGIS_PROBER_URL is correct.");
    }
    const json = (await res.json()) as T & { error?: string };
    if (!res.ok) throw new Error(`Prober refused the request: ${json.error ?? res.status}`);
    return json;
  }

  /** The only call that may name an unverified domain. The prober fetches the challenge and nothing else. */
  verify(d: DomainRow, method: "dns" | "http", scan: string) {
    // The DNS challenge lives on a subdomain, so that lookup needs the wider scope.
    const g = this.grant({ ...d, subdomains: method === "dns", exclude: [] }, scan, ["verify"], 3);
    return this.post<VerifyResult>("/v1/verify", { grant: g, method, token: d.challenge }, AbortSignal.timeout(30_000));
  }

  /** Every grant for real scanning passes through here, so an unverified domain cannot get one. */
  scanGrant(d: DomainRow, scan: string, hosts: number) {
    if (d.status !== "verified" || d.paused) throw new Error(`${d.root} is not authorized for scanning`);
    // At most 5 connections per host; see docs/what-aegis-sends.md.
    return this.grant(d, scan, ["resolve", "probe"], hosts * 5);
  }

  resolve = (grant: string, names: string[], signal: AbortSignal) =>
    this.post<{ results: Record<string, DnsResult>; receipts: Receipt[] }>("/v1/resolve", { grant, names }, signal);

  probe = (grant: string, hostname: string, signal: AbortSignal) => this.post<ProbeResult>("/v1/probe", { grant, hostname }, signal);
}
