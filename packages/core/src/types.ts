/** Shapes returned by the prober. Keep in step with prober/internal/probe. */

export type ConnStatus =
  | "ok"
  | "refused"
  | "timeout"
  | "unreachable"
  | "error"
  | "skipped"
  | "budget"
  | "out_of_scope";

export interface Receipt {
  at: string;
  proto: "dns" | "tls" | "http" | "https";
  host: string;
  address?: string;
  port?: number;
  detail: string;
  outcome: string;
  ms: number;
}

export interface DnsResult {
  status: "ok" | "nxdomain" | "error";
  addresses: string[];
  blockedAddresses: string[];
  cnameChain: string[];
  records: Record<string, string[]>;
  failedTypes: string[];
}

export interface CertInfo {
  fingerprint: string;
  subject: string;
  issuer: string;
  serial: string;
  names: string[];
  notBefore: string;
  notAfter: string;
  key: string;
  keyBits: number;
  signature: string;
  selfSigned: boolean;
  hostnameOk: boolean;
  trusted: boolean;
  trustProblem?: string;
}

export interface TlsResult {
  status: ConnStatus;
  reason?: string;
  version?: string;
  cipher?: string;
  legacy?: string;
  certificate?: CertInfo;
}

export interface CookieInfo {
  name: string;
  secure: boolean;
  httpOnly: boolean;
  sameSite: string;
}

export interface HttpResult {
  status: ConnStatus;
  reason?: string;
  scheme: "http" | "https";
  statusCode?: number;
  location?: string;
  title?: string;
  headers?: Record<string, string[]>;
  cookies?: CookieInfo[];
}

export interface ProbeResult {
  hostname: string;
  observedAt: string;
  dns: DnsResult;
  tls: TlsResult;
  http: HttpResult;
  https: HttpResult;
  securityTxt: { status: "present" | "absent" | "unknown"; contact?: string; expires?: string } | null;
  receipts: Receipt[];
}

export const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
export type Severity = (typeof SEVERITIES)[number];

export const CRITICALITIES = ["critical", "high", "normal", "low"] as const;
export type Criticality = (typeof CRITICALITIES)[number];
