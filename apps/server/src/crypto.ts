import { createCipheriv, createDecipheriv, createHash, randomBytes, scrypt, timingSafeEqual } from "node:crypto";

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
