import Fastify from "fastify";
import { describe, expect, it } from "vitest";
import { loadConfig } from "./config";

const key = Buffer.alloc(32, 1).toString("base64");
const load = (AEGIS_TRUST_PROXY: string) =>
  loadConfig({ DATABASE_URL: "postgres://x", AEGIS_GRANT_PRIVATE_KEY: key, AEGIS_SECRET_KEY: key, AEGIS_TRUST_PROXY })
    .AEGIS_TRUST_PROXY;

/** The client address the API would use for a connection from `peer`. */
async function clientIp(setting: string, peer: string, forwarded: string) {
  const f = Fastify({ trustProxy: load(setting) });
  f.get("/", async (r) => r.ip);
  return (await f.inject({ url: "/", remoteAddress: peer, headers: { "x-forwarded-for": forwarded } })).body;
}

describe("AEGIS_TRUST_PROXY", () => {
  // The first entry is whatever the client claimed; the last was added by the proxy.
  const spoofed = "1.2.3.4, 9.9.9.9";
  it.each([
    ["", "10.0.0.2", "10.0.0.2"],
    ["1", "10.0.0.2", "9.9.9.9"],
    ["1", "8.8.8.8", "8.8.8.8"], // connected directly, so the header is not from a proxy
    ["10.0.0.0/8", "10.0.0.2", "9.9.9.9"],
    ["10.0.0.0/8", "8.8.8.8", "8.8.8.8"],
  ])("%j, connection from %s", async (setting, peer, want) =>
    expect(await clientIp(setting, peer, spoofed)).toBe(want),
  );
  it.each(["true", "yes", "10.0.0.0/33", "0.0.0.0/0", "proxy.internal"])("refuses %s", (v) =>
    expect(() => load(v)).toThrow(/AEGIS_TRUST_PROXY/),
  );
});
