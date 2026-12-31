import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createHmac,
  randomBytes,
  scrypt,
  timingSafeEqual,
} from "node:crypto";

export const sha256 = (s: string) => createHash("sha256").update(s).digest("hex");
export const randomToken = (bytes = 32) => randomBytes(bytes).toString("base64url");

const N = 2 ** 16;
const kdf = (password: string, salt: Buffer, n: number) =>
  new Promise<Buffer>((ok, no) =>
    scrypt(password.normalize("NFKC"), salt, 32, { N: n, r: 8, p: 1, maxmem: 256 * n * 8 }, (e, k) =>
      e ? no(e) : ok(k),
    ),
  );

export async function hashPassword(password: string) {
  const salt = randomBytes(16);
  return `scrypt$${N}$${salt.toString("base64")}$${(await kdf(password, salt, N)).toString("base64")}`;
}

export async function checkPassword(password: string, stored: string) {
  const [, n, salt, key] = stored.split("$");
  if (!n || !salt || !key) return false;
  return timingSafeEqual(await kdf(password, Buffer.from(salt, "base64"), Number(n)), Buffer.from(key, "base64"));
}

/** AES-256-GCM, with the row's identity as associated data so values cannot be swapped between rows. */
export function seal(key: string, value: unknown, context: string) {
  const iv = randomBytes(12);
  const c = createCipheriv("aes-256-gcm", Buffer.from(key, "base64"), iv).setAAD(Buffer.from(context));
  const body = Buffer.concat([c.update(JSON.stringify(value), "utf8"), c.final()]);
  return Buffer.concat([iv, c.getAuthTag(), body]).toString("base64");
}

export function open<T>(key: string, sealed: string, context: string): T {
  const b = Buffer.from(sealed, "base64");
  const d = createDecipheriv("aes-256-gcm", Buffer.from(key, "base64"), b.subarray(0, 12)).setAAD(Buffer.from(context));
  d.setAuthTag(b.subarray(12, 28));
  return JSON.parse(Buffer.concat([d.update(b.subarray(28)), d.final()]).toString("utf8")) as T;
}

const BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function base32Encode(buf: Buffer): string {
  let bits = 0;
  let value = 0;
  let out = "";
  for (const b of buf) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += BASE32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += BASE32[(value << (5 - bits)) & 31];
  return out;
}

export function base32Decode(str: string): Buffer {
  const clean = str.toUpperCase().replace(/[^A-Z2-7]/g, "");
  let bits = 0;
  let value = 0;
  const bytes: number[] = [];
  for (const ch of clean) {
    const idx = BASE32.indexOf(ch);
    if (idx < 0) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
}

/** Generates a 160-bit RFC 6238 TOTP secret encoded as Base32. */
export const generateTotpSecret = () => base32Encode(randomBytes(20));

export const totpUri = (secret: string, email: string, issuer = "Aegis") =>
  `otpauth://totp/${encodeURIComponent(issuer)}:${encodeURIComponent(email)}?secret=${secret}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=30`;

/** Computes the 6-digit RFC 6238 TOTP code for a given timestamp. */
export function totpCode(secret: string, timeMs = Date.now(), stepSeconds = 30): string {
  const counter = Math.floor(timeMs / 1000 / stepSeconds);
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const digest = createHmac("sha1", base32Decode(secret)).update(msg).digest();
  const offset = (digest[digest.length - 1] ?? 0) & 0x0f;
  const bin =
    (((digest[offset] ?? 0) & 0x7f) << 24) |
    (((digest[offset + 1] ?? 0) & 0xff) << 16) |
    (((digest[offset + 2] ?? 0) & 0xff) << 8) |
    ((digest[offset + 3] ?? 0) & 0xff);
  return String(bin % 1_000_000).padStart(6, "0");
}

/**
 * Matches a 6-digit TOTP code across +-window time steps (default +-30s) and
 * returns the matched step counter so callers can reject replayed codes.
 */
export function matchTotpStep(
  secret: string,
  code: string,
  timeMs = Date.now(),
  window = 1,
  stepSeconds = 30,
): number | null {
  const normalized = code.replace(/\s+/g, "");
  if (!/^\d{6}$/.test(normalized)) return null;
  const target = Buffer.from(normalized, "utf8");
  const baseStep = Math.floor(timeMs / 1000 / stepSeconds);
  let matched: number | null = null;
  for (let delta = -window; delta <= window; delta++) {
    const step = baseStep + delta;
    const candidate = Buffer.from(totpCode(secret, step * stepSeconds * 1000, stepSeconds), "utf8");
    if (timingSafeEqual(candidate, target)) matched = step;
  }
  return matched;
}

/** Verifies a 6-digit TOTP code allowing +-window time steps (default +-30s). */
export function verifyTotp(secret: string, code: string, timeMs = Date.now(), window = 1): boolean {
  return matchTotpStep(secret, code, timeMs, window) !== null;
}

/** Generates single-use recovery codes and their SHA-256 hashes. */
export function generateRecoveryCodes(count = 8): { codes: string[]; hashes: string[] } {
  const codes: string[] = [];
  const hashes: string[] = [];
  for (let i = 0; i < count; i++) {
    const raw = randomBytes(5).toString("hex").toUpperCase();
    const formatted = `${raw.slice(0, 5)}-${raw.slice(5, 10)}`;
    codes.push(formatted);
    hashes.push(sha256(formatted));
  }
  return { codes, hashes };
}
