import { createPrivateKey, createPublicKey, generateKeyPairSync, type KeyObject, sign } from "node:crypto";
import { isHostname } from "./scope";

/** Claims checked by the prober (prober/internal/grant) before any packet is sent. */
export interface GrantClaims {
  v: 1;
  gid: string;
  scan: string;
  org: string;
  root: string;
  sub: boolean;
  exclude: string[];
  ops: ("verify" | "resolve" | "probe" | "inspect" | "ports" | "crawl")[];
  rps: number;
  budget: number;
  iat: number;
  exp: number;
}

/** The prober rejects anything longer than 30 minutes. */
export const GRANT_TTL_SECONDS = 15 * 60;

export function signGrant(key: KeyObject, claims: Omit<GrantClaims, "v" | "iat" | "exp">, now = Date.now()): string {
  if (!isHostname(claims.root)) throw new Error(`refusing to sign a grant for "${claims.root}"`);
  const iat = Math.floor(now / 1000);
  const body: GrantClaims = { v: 1, ...claims, iat, exp: iat + GRANT_TTL_SECONDS };
  const message = `aegis1.${Buffer.from(JSON.stringify(body)).toString("base64url")}`;
  return `${message}.${sign(null, Buffer.from(message), key).toString("base64url")}`;
}

// Raw 32-byte keys are wrapped in fixed DER headers so that configuration stays
// a single base64 line on both sides.
const PKCS8 = Buffer.from("302e020100300506032b657004220420", "hex");

export function loadSigningKey(base64: string): KeyObject {
  const seed = Buffer.from(base64, "base64");
  if (seed.length !== 32)
    throw new Error("AEGIS_GRANT_PRIVATE_KEY must be a base64 32-byte Ed25519 seed (run `pnpm keygen`)");
  return createPrivateKey({ key: Buffer.concat([PKCS8, seed]), format: "der", type: "pkcs8" });
}

export const publicKeyOf = (key: KeyObject) =>
  createPublicKey(key).export({ format: "der", type: "spki" }).subarray(-32).toString("base64");

export function generateGrantKeys() {
  const { privateKey } = generateKeyPairSync("ed25519");
  const seed = privateKey.export({ format: "der", type: "pkcs8" }).subarray(-32).toString("base64");
  return { privateKey: seed, publicKey: publicKeyOf(privateKey) };
}
