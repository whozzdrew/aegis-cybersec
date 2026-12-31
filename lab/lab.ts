import http from "node:http";
import https from "node:https";
import { createServer, type Server, type Socket } from "node:net";
import { createSecureContext, type SecureContext } from "node:tls";
import { fileURLToPath } from "node:url";
import { Authority, type CertSpec } from "./certs";
import { type DnsLog, type DnsMode, startDns } from "./dns";
import { CACHE_IP, loggedNames, ROOT, type Site, sites, vulnLoggedNames, vulnSites, vulnZone, zone } from "./hosts";
import { startFakeServices } from "./ports";

export { ROOT };
export const STATE_DIR = fileURLToPath(new URL(".state", import.meta.url));

export interface LabOptions {
  /** Bind address. Loopback by default; the demo container sets 0.0.0.0. */
  host: string;
  dnsPort: number;
  httpPort: number;
  httpsPort: number;
  controlPort: number;
  stateDir: string;
}
export const DEFAULTS: LabOptions = {
  host: "127.0.0.1",
  dnsPort: 5354,
  httpPort: 18080,
  httpsPort: 18443,
  controlPort: 18099,
  stateDir: STATE_DIR,
};

/** What a target actually received, recorded on its side of the wire. */
export type Hit = { at: number } & (
  | ({ kind: "dns" } & DnsLog)
  | { kind: "tcp"; port: "http" | "https"; host: string }
  | {
      kind: "request";
      scheme: "http" | "https";
      host: string;
      method: string;
      path: string;
      userAgent: string;
      scan: string;
    }
);

export type WebMode = "ok" | "reset" | "hang" | "503";
export interface Received {
  headers: http.IncomingHttpHeaders;
  body: string;
}

export async function startLab(options: Partial<LabOptions> = {}) {
  const o = { ...DEFAULTS, ...options };
  const ca = new Authority(o.stateDir);
  let records = zone();
  let web = sites();
  let ct = loggedNames();
  let dnsMode: DnsMode = "ok";
  let webMode: WebMode = "ok";
  let contexts = new Map<string, SecureContext>();
  const issued = new Map<string, { key: string; cert: string }>();
  const hits: Hit[] = [];
  const webhooks: Received[] = [];
  // Started with the vulnerable hosts and stopped with them. The demo runs
  // them in their own container instead, so it switches this off.
  const fakePorts = process.env.LAB_FAKE_PORTS !== "off";
  let stopFakePorts: (() => Promise<void>) | null = null;

  const secure = (host: string, s: Site, fresh = false) => {
    const id = JSON.stringify(s.cert);
    const c = (!fresh && issued.get(id)) || ca.issue(s.cert);
    issued.set(id, c);
    contexts.set(
      host,
      createSecureContext({
        ...c,
        ...(s.legacyTls ? { minVersion: "TLSv1", ciphers: "DEFAULT@SECLEVEL=0" } : { minVersion: "TLSv1.2" }),
      }),
    );
  };
  const issueAll = () => {
    contexts = new Map();
    for (const [h, s] of web) secure(h, s);
  };
  issueAll();

  const handler =
    (scheme: "http" | "https"): http.RequestListener =>
    (req, res) => {
      const host = (req.headers.host ?? "").replace(/:\d+$/, "").toLowerCase();
      hits.push({
        at: Date.now(),
        kind: "request",
        scheme,
        host,
        method: req.method ?? "",
        path: req.url ?? "",
        userAgent: String(req.headers["user-agent"] ?? ""),
        scan: String(req.headers["x-aegis-scan"] ?? ""),
      });
      const s = web.get(host);
      if (webMode === "503")
        return void res.writeHead(503, { "content-type": "text/html" }).end("<title>Service unavailable</title>");
      if (!s) return void res.writeHead(404).end();
      if (scheme === "http" && !s.cleartext)
        return void res.writeHead(301, { location: `https://${host}${req.url}` }).end();
      const file = s.files?.[req.url ?? ""];
      if (file !== undefined) return void res.writeHead(200, { "content-type": "text/plain" }).end(file);
      if (req.url !== "/") return void res.writeHead(404, { "content-type": "text/plain" }).end("not found");
      const type = String(s.headers["content-type"] ?? "");
      const body = type.includes("json")
        ? '{"service":"lab"}'
        : s.title
          ? `<!doctype html><html><head><title>${s.title}</title></head><body><h1>${s.title}</h1></body></html>`
          : "";
      res.writeHead(s.status, s.headers).end(body);
    };

  const plain = http.createServer(handler("http"));
  const sni = (name: string, cb: (e: Error | null, c?: SecureContext) => void) =>
    cb(null, contexts.get(name) ?? contexts.get(ROOT));
  // Protocol versions belong to the listener, not to the certificate chosen by SNI, hence two of them.
  const modern = https.createServer({ SNICallback: sni, minVersion: "TLSv1.2" }, handler("https"));
  const legacy = https.createServer(
    { SNICallback: sni, minVersion: "TLSv1", ciphers: "DEFAULT@SECLEVEL=0" },
    handler("https"),
  );
  for (const s of [plain, modern, legacy])
    s.on("clientError", (_e, sock) => sock.destroy()).on("tlsClientError", () => {});

  // Each port is a plain listener that notes the connection before passing it on,
  // so handshakes that never become a request are recorded too.
  const open = new Set<Socket>();
  const listener = (port: "http" | "https") =>
    createServer((s) => {
      open.add(s);
      s.on("close", () => open.delete(s)).on("error", () => s.destroy());
      const hit = { at: Date.now(), kind: "tcp" as const, port, host: "" };
      hits.push(hit);
      if (webMode === "reset") return void s.resetAndDestroy();
      if (webMode === "hang") return void s.resume();
      if (port === "http") return void plain.emit("connection", s);
      s.once("readable", () => {
        const hello = s.read() as Buffer | null;
        if (!hello) return void s.destroy();
        hit.host = serverName(hello);
        s.unshift(hello);
        (web.get(hit.host)?.legacyTls ? legacy : modern).emit("connection", s);
      });
    });
  const httpFront = listener("http");
  const httpsFront = listener("https");

  const lab = {
    options: o,
    caFile: ca.caFile,
    hits,
    webhooks,
    clear() {
      hits.length = 0;
      webhooks.length = 0;
    },
    setDns(name: string, type: string, data: unknown[] | null) {
      const r = records.get(name) ?? new Map<string, unknown[]>();
      if (data?.length) r.set(type, data);
      else r.delete(type);
      if (r.size) records.set(name, r);
      else records.delete(name);
    },
    publishOwnership(value: string | null, method: "dns" | "http" = "dns") {
      if (method === "dns") return lab.setDns(`_aegis-challenge.${ROOT}`, "TXT", value === null ? null : [value]);
      const root = web.get(ROOT) as Site;
      const { "/.well-known/aegis-verification.txt": _, ...files } = root.files ?? {};
      root.files = value === null ? files : { ...files, "/.well-known/aegis-verification.txt": value };
    },
    /** Headers are merged; null removes one. A `cert` patch always issues a new certificate. */
    setSite(
      host: string,
      p: {
        cert?: Partial<CertSpec>;
        headers?: Record<string, string | string[] | null>;
        status?: number;
        title?: string;
        cleartext?: boolean;
      },
    ) {
      const s = web.get(host);
      if (!s) throw new Error(`${host} is not a lab web host`);
      const headers = { ...s.headers };
      for (const [k, v] of Object.entries(p.headers ?? {})) {
        if (v === null) delete headers[k.toLowerCase()];
        else headers[k.toLowerCase()] = v;
      }
      const next: Site = {
        ...s,
        status: p.status ?? s.status,
        title: p.title ?? s.title,
        cleartext: p.cleartext ?? s.cleartext,
        headers,
        cert: { ...s.cert, ...p.cert },
      };
      web.set(host, next);
      if (p.cert) secure(host, next, true);
    },
    /** Add (or remove) the deliberately-vulnerable hosts. Default lab state is unchanged until armed. */
    async armVuln(on: boolean) {
      if (on) {
        for (const [n, r] of vulnZone()) records.set(n, r);
        for (const [h, s] of vulnSites()) web.set(h, s);
        ct = [...new Set([...ct, ...vulnLoggedNames()])];
        if (fakePorts && !stopFakePorts)
          stopFakePorts = await startFakeServices(CACHE_IP, (port, why) =>
            console.warn(`lab: port ${port} not opened (${why})`),
          );
      } else {
        await stopFakePorts?.();
        stopFakePorts = null;
        for (const n of vulnZone().keys()) records.delete(n);
        for (const h of vulnSites().keys()) web.delete(h);
        ct = ct.filter((n) => !vulnLoggedNames().includes(n));
      }
      issueAll();
    },
    /** Set or remove a single served file on a host, e.g. to fix an exposure and rescan. */
    setFile(host: string, path: string, content: string | null) {
      const s = web.get(host);
      if (!s) throw new Error(`${host} is not a lab web host`);
      const files = { ...(s.files ?? {}) };
      if (content === null) delete files[path];
      else files[path] = content;
      web.set(host, { ...s, files });
    },
    setOutage(p: { dns?: DnsMode; web?: WebMode }) {
      dnsMode = p.dns ?? dnsMode;
      webMode = p.web ?? webMode;
    },
    setLoggedNames(names: string[]) {
      ct = names;
    },
    async reset() {
      await stopFakePorts?.();
      stopFakePorts = null;
      records = zone();
      web = sites();
      ct = loggedNames();
      dnsMode = "ok";
      webMode = "ok";
      issueAll();
      lab.clear();
    },
    stop: async () => {},
  };

  const control = http.createServer(async (req, res) => {
    const u = new URL(req.url ?? "/", "http://lab");
    const json = (code: number, v: unknown) =>
      res.writeHead(code, { "content-type": "application/json" }).end(JSON.stringify(v, null, 2));
    let raw = "";
    for await (const c of req) raw += c;
    try {
      if (req.method === "GET" && u.pathname === "/" && u.searchParams.has("q"))
        return json(
          200,
          ct.map((name_value) => ({ name_value })),
        );
      if (req.method === "POST" && u.pathname === "/hook") {
        webhooks.push({ headers: req.headers, body: raw });
        return json(200, { ok: true });
      }
      const body = raw ? JSON.parse(raw) : {};
      switch (`${req.method} ${u.pathname}`) {
        case "GET /":
          return json(200, HELP);
        case "GET /state":
          return json(200, {
            dnsMode,
            webMode,
            dns: Object.fromEntries([...records].map(([n, r]) => [n, Object.fromEntries(r)])),
            sites: Object.fromEntries(web),
          });
        case "GET /hits":
          return json(200, hits);
        case "GET /hooks":
          return json(200, webhooks);
        case "POST /ownership":
          lab.publishOwnership(body.value, body.method);
          break;
        case "DELETE /ownership":
          lab.publishOwnership(null, u.searchParams.get("method") === "http" ? "http" : "dns");
          break;
        case "POST /dns":
          lab.setDns(body.name, body.type, body.data);
          break;
        case "POST /site":
          lab.setSite(body.host, body);
          break;
        case "POST /vuln":
          await lab.armVuln(body.on !== false);
          break;
        case "POST /expose":
          lab.setFile(body.host, body.path, body.content ?? null);
          break;
        case "POST /outage":
          lab.setOutage(body);
          break;
        case "POST /reset":
          await lab.reset();
          break;
        default:
          return json(404, HELP);
      }
      return json(200, { ok: true });
    } catch (e) {
      return json(400, { error: e instanceof Error ? e.message : String(e) });
    }
  });

  const listen = (s: Server, port: number) =>
    new Promise<void>((ok, no) => s.once("error", no).listen(port, o.host, ok));
  await listen(httpFront, o.httpPort);
  await listen(httpsFront, o.httpsPort);
  await listen(control, o.controlPort);
  const stopDns = await startDns(
    o.dnsPort,
    () => records,
    () => dnsMode,
    (q) => hits.push({ at: Date.now(), kind: "dns", ...q }),
    o.host,
  );
  lab.stop = async () => {
    await stopFakePorts?.();
    for (const s of open) s.destroy();
    control.closeAllConnections();
    await Promise.all([stopDns(), ...[httpFront, httpsFront, control].map((s) => new Promise((ok) => s.close(ok)))]);
  };
  return lab;
}
export type Lab = Awaited<ReturnType<typeof startLab>>;

const HELP = {
  "GET /state": "current DNS records and sites",
  "GET /hits": "everything the lab has received",
  "GET /hooks": "webhooks received at POST /hook",
  "POST /ownership": { value: "aegis-verify=...", method: "dns (default) or http" },
  "DELETE /ownership": "remove the challenge; ?method=http for the file",
  "POST /dns": { name: `api.${ROOT}`, type: "A", data: ["127.0.0.1"] },
  "POST /site": {
    host: `shop.${ROOT}`,
    cleartext: false,
    headers: { "x-frame-options": null },
    cert: { expiresInDays: 90 },
  },
  "POST /outage": { dns: "ok | servfail | drop", web: "ok | reset | hang | 503" },
  "POST /vuln": { on: "true to add the deliberately-vulnerable hosts, false to remove them" },
  "POST /expose": {
    host: `env-leak.${ROOT}`,
    path: "/.env",
    content: "file body, or null to remove (fix the exposure)",
  },
  "POST /reset": "back to the initial state",
};

/** Reads the SNI extension from a TLS ClientHello. */
function serverName(b: Buffer): string {
  try {
    let i = 5 + 4 + 2 + 32;
    i += 1 + b.readUInt8(i);
    i += 2 + b.readUInt16BE(i);
    i += 1 + b.readUInt8(i);
    const end = i + 2 + b.readUInt16BE(i);
    for (i += 2; i < end; i += 4 + b.readUInt16BE(i + 2))
      if (b.readUInt16BE(i) === 0) return b.toString("latin1", i + 9, i + 9 + b.readUInt16BE(i + 7)).toLowerCase();
  } catch {
    // not a ClientHello
  }
  return "";
}
