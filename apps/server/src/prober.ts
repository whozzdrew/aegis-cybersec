import { type KeyObject, randomUUID } from "node:crypto";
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
  firstMissingAt: Date | null;
}

export interface VerifyResult {
  outcome: "found" | "missing" | "error";
  detail: string;
  receipts: Receipt[];
}

/** A call that gave no answer. Whatever was sent before it failed is in `receipts`. */
export class ProberError extends Error {
  constructor(
    message: string,
    readonly receipts: Receipt[],
    readonly accounted: boolean,
    options?: ErrorOptions,
  ) {
    super(message, options);
  }
}

// The prober already removes NUL, which PostgreSQL cannot store. This text comes
// from monitored hosts, so it is worth making sure.
const parse = (text: string) => JSON.parse(text, (_k, v) => (typeof v === "string" ? v.replaceAll("\0", "") : v));

/** Per-host connection budget for the passive probe (DNS resolve is budgeted separately). */
const PASSIVE_BUDGET = 5;
/**
 * Extra per-host GETs the active inspection may make: the compiled-in allowlist
 * in spec/inspect-paths.json, plus headroom.
 */
const INSPECT_BUDGET = 26;
/** Extra per-host TCP connects for the compiled-in non-80/443 port allowlist (18 ports + headroom). */
const PORTS_BUDGET = 20;
/** Extra per-host GETs for the bounded same-origin crawler (up to 16 pages + CORS pre-check). */
const CRAWL_BUDGET = 20;

/** Each grant covers one call, so its receipts are exactly that call's traffic. */
export class Prober {
  constructor(
    private readonly url: string,
    private readonly key: KeyObject,
    /** When true, scan grants also permit the "inspect" op and carry the extra budget for it. */
    private readonly activeChecks = true,
    /** When true, scan grants also permit the "ports" op for non-80/443 TCP port checks. */
    private readonly portScan = true,
    /** When true, scan grants also permit the "crawl" op for bounded same-origin DAST checks. */
    private readonly crawlEnabled = true,
  ) {}

  private grant(d: DomainRow, scan: string, ops: GrantClaims["ops"], budget: number) {
    return signGrant(this.key, {
      gid: randomUUID(),
      scan,
      org: d.orgId,
      root: d.root,
      sub: d.subdomains,
      exclude: d.exclude,
      ops,
      rps: d.maxRps,
      budget,
    });
  }

  private send(path: string, body: unknown, signal: AbortSignal) {
    return fetch(new URL(path, this.url), {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
      signal,
    });
  }

  private async post<T>(path: string, body: { grant: string; [k: string]: unknown }, signal: AbortSignal): Promise<T> {
    let why = "The prober is not reachable. Check that it is running and that AEGIS_PROBER_URL is correct.";
    try {
      const res = await this.send(path, body, signal);
      const json = parse(await res.text());
      if (res.ok) return json as T;
      why = `Prober refused the request: ${json.error ?? res.status}`;
    } catch (e) {
      if (signal.aborted) why = signal.reason instanceof Error ? signal.reason.message : "The request was stopped.";
      else if (e instanceof SyntaxError) why = "The prober sent an unreadable answer.";
    }
    // Stops the work if it is still running, and collects what it had sent.
    const rest = await this.send("/v1/receipts", { grant: body.grant }, AbortSignal.timeout(10_000))
      .then(async (r) => (r.ok ? (parse(await r.text()) as { receipts: Receipt[] }).receipts : null))
      .catch(() => null);
    throw new ProberError(why, rest ?? [], rest !== null, { cause: signal.reason });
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
    const ops: GrantClaims["ops"] = ["resolve", "probe"];
    let perHost = PASSIVE_BUDGET;
    if (this.activeChecks) {
      ops.push("inspect");
      perHost += INSPECT_BUDGET;
    }
    if (this.portScan) {
      ops.push("ports");
      perHost += PORTS_BUDGET;
    }
    if (this.crawlEnabled) {
      ops.push("crawl");
      perHost += CRAWL_BUDGET;
    }
    return this.grant(d, scan, ops, hosts * perHost);
  }

  resolve = (grant: string, names: string[], signal: AbortSignal) =>
    this.post<{ results: Record<string, DnsResult>; receipts: Receipt[] }>("/v1/resolve", { grant, names }, signal);

  probe = (grant: string, hostname: string, signal: AbortSignal) =>
    this.post<ProbeResult>("/v1/probe", { grant, hostname }, signal);
}
