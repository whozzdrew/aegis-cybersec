import { describe, expect, it } from "vitest";
import {
  base32Decode,
  base32Encode,
  generateRecoveryCodes,
  generateTotpSecret,
  matchTotpStep,
  open,
  seal,
  sha256,
  totpCode,
  totpUri,
  verifyTotp,
} from "./crypto";

describe("TOTP & auth crypto helpers", () => {
  it("round-trips base32 encoding", () => {
    const raw = Buffer.from("12345678901234567890", "ascii");
    const enc = base32Encode(raw);
    expect(enc).toBe("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
    expect(base32Decode(enc).equals(raw)).toBe(true);
  });

  it("matches RFC 6238 SHA-1 test vector at T=59s", () => {
    // RFC 6238 Appendix B: key = "12345678901234567890", T=59s -> 6-digit suffix of 94287082 = 287082
    const secret = base32Encode(Buffer.from("12345678901234567890", "ascii"));
    expect(totpCode(secret, 59_000)).toBe("287082");
  });

  it("verifies codes within +-1 step window, rejects outside window, and returns step for replay tracking", () => {
    const secret = generateTotpSecret();
    const now = 1_700_000_000_000;
    const baseStep = Math.floor(now / 1000 / 30);
    const current = totpCode(secret, now);
    const prev = totpCode(secret, now - 30_000);
    const old = totpCode(secret, now - 120_000);
    expect(verifyTotp(secret, current, now)).toBe(true);
    expect(verifyTotp(secret, prev, now)).toBe(true);
    expect(verifyTotp(secret, old, now)).toBe(false);
    expect(verifyTotp(secret, "abcdef", now)).toBe(false);
    expect(matchTotpStep(secret, current, now)).toBe(baseStep);
    expect(matchTotpStep(secret, prev, now)).toBe(baseStep - 1);
    expect(matchTotpStep(secret, old, now)).toBeNull();
  });

  it("formats otpauth URI and generates hashed recovery codes", () => {
    const secret = generateTotpSecret();
    const uri = totpUri(secret, "admin@example.com");
    expect(uri).toContain(`secret=${secret}`);
    expect(uri).toContain("issuer=Aegis");

    const { codes, hashes } = generateRecoveryCodes(8);
    expect(codes).toHaveLength(8);
    expect(hashes).toHaveLength(8);
    expect(hashes[0]).toBe(sha256(codes[0]!));
  });

  it("seals and opens TOTP secrets bound to user ID context", () => {
    const key = Buffer.alloc(32, 7).toString("base64");
    const secret = generateTotpSecret();
    const sealed = seal(key, secret, "user-123");
    expect(open<string>(key, sealed, "user-123")).toBe(secret);
    expect(() => open<string>(key, sealed, "user-999")).toThrow();
  });
});
