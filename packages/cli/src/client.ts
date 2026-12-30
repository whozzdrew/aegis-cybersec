import type { Credentials } from "./config";
import { CliError } from "./errors";

export type Json = Record<string, any>;
export type Query = Record<string, string | number | undefined>;

export class ApiError extends CliError {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
  ) {
    super(message);
  }
}

export const PAGE = 200; // the largest page the API returns

export class Client {
  private org: string | null = null;
  constructor(private readonly c: Credentials) {}

  async send(method: string, path: string, opts: { query?: Query; body?: unknown } = {}): Promise<Response> {
    const url = new URL(`${this.c.url}/api/v1${path}`);
    for (const [k, v] of Object.entries(opts.query ?? {})) if (v !== undefined) url.searchParams.set(k, String(v));
    let res: Response;
    try {
      res = await fetch(url, {
        method,
        redirect: "manual", // the token must not follow a redirect to another address
        headers: {
          authorization: `Bearer ${this.c.token}`,
          accept: "application/json",
          "user-agent": "aegis-cli/0.1.0",
          ...(opts.body === undefined ? {} : { "content-type": "application/json" }),
        },
        body: opts.body === undefined ? undefined : JSON.stringify(opts.body),
        signal: AbortSignal.timeout(60_000),
      });
    } catch (e) {
      const err = e as Error & { cause?: { code?: string; message?: string } };
      const why =
        err.name === "TimeoutError"
          ? "no answer within 60 seconds"
          : (err.cause?.code ?? err.cause?.message ?? err.message);
      throw new CliError(`Could not reach ${this.c.url}: ${why}`);
    }
    if (res.status >= 300 && res.status < 400)
      throw new CliError(
        `${this.c.url} redirects to ${res.headers.get("location") ?? "another address"}. Use the final URL instead.`,
      );
    if (!res.ok) {
      const body = (await res.json().catch(() => null)) as { error?: { code?: string; message?: string } } | null;
      throw new ApiError(
        res.status,
        body?.error?.code ?? "http",
        body?.error?.message ?? `The server answered ${res.status}.`,
      );
    }
    return res;
  }

  async json<T = Json>(method: string, path: string, opts?: { query?: Query; body?: unknown }): Promise<T> {
    const res = await this.send(method, path, opts);
    try {
      return (await res.json()) as T;
    } catch {
      throw new CliError(`${this.c.url} did not answer with JSON. Is it an Aegis server?`);
    }
  }

  async whoami(): Promise<{ role: string; organization: { id: string; name: string } }> {
    const t = await this.json("GET", "/token");
    if (typeof t.organization?.id !== "string")
      throw new CliError(`${this.c.url} did not say which organization the token belongs to.`);
    return t as { role: string; organization: { id: string; name: string } };
  }

  /** A token belongs to one organization, so commands never ask for it. */
  async inOrg(path: string): Promise<string> {
    this.org ??= (await this.whoami()).organization.id;
    return `/orgs/${encodeURIComponent(this.org)}${path}`;
  }

  /** Reads up to `limit` items, however many pages that takes. */
  async list(path: string, query: Query, limit: number): Promise<{ total: number; items: Json[] }> {
    const p = await this.inOrg(path);
    const items: Json[] = [];
    let total = 0;
    while (items.length < limit) {
      const r = await this.json("GET", p, {
        query: { ...query, limit: Math.min(PAGE, limit - items.length), offset: items.length },
      });
      total = r.total;
      items.push(...r.items);
      if (r.items.length === 0 || items.length >= total) break;
    }
    return { total, items };
  }
}
