import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { addressAllowed, postJson } from "./outbound";

describe("webhook addresses", () => {
  const vectors: { address: string; allowed: boolean }[] = JSON.parse(
    readFileSync(new URL("../../../spec/address-vectors.json", import.meta.url), "utf8"),
  );
  it.each(vectors)("$address allowed: $allowed", ({ address, allowed }) =>
    expect(addressAllowed(address, "")).toBe(allowed),
  );
  it("opens exactly the listed exceptions", () => {
    expect(addressAllowed("127.0.0.2", "127.0.0.0/8, fd00::/8")).toBe(true);
    expect(addressAllowed("fd00::1", "127.0.0.0/8, fd00::/8")).toBe(true);
    expect(addressAllowed("10.0.0.1", "127.0.0.0/8, fd00::/8")).toBe(false);
  });
  it("fails closed on invalid IPs and strips IPv6 zone IDs", () => {
    expect(addressAllowed("fe80::1%eth0", "")).toBe(false);
    expect(addressAllowed("not-an-ip", "")).toBe(false);
    expect(addressAllowed("", "")).toBe(false);
    expect(addressAllowed("127.0.0.1", "not-a-cidr")).toBe(false);
  });
  it("rejects non-http(s) webhook URLs", async () => {
    await expect(postJson("ftp://93.184.216.34/hook", "{}", {}, "")).rejects.toThrow(/http and https/i);
  });
});
