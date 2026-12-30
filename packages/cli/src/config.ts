import { randomUUID } from "node:crypto";
import { mkdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { CliError } from "./errors";

export interface Credentials {
  url: string;
  token: string;
}

type Env = Record<string, string | undefined>;

export const configPath = (env: Env) => join(env.XDG_CONFIG_HOME || join(homedir(), ".config"), "aegis", "config.json");

/** Accepts http(s) URLs only and drops anything after the origin and path. */
export function normalizeUrl(input: string): string {
  let u: URL;
  try {
    u = new URL(input.trim());
  } catch {
    throw new CliError(`"${input.trim()}" is not a URL. Include the scheme, for example https://aegis.example.com.`);
  }
  if (u.protocol !== "https:" && u.protocol !== "http:")
    throw new CliError("The server URL must start with https:// or http://.");
  if (u.username || u.password) throw new CliError("The server URL must not contain credentials.");
  return `${u.origin}${u.pathname.replace(/\/+$/, "")}`;
}

/** True when a token sent to this URL would cross a network unencrypted. */
export function isCleartext(url: string): boolean {
  const u = new URL(url);
  return u.protocol === "http:" && !/^(localhost|127(\.\d+){3}|\[::1\])$/.test(u.hostname);
}

export async function readConfig(env: Env): Promise<Credentials | null> {
  const path = configPath(env);
  let text: string;
  try {
    text = await readFile(path, "utf8");
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw new CliError(`Could not read ${path}: ${(e as Error).message}`);
  }
  try {
    const c = JSON.parse(text) as Partial<Credentials>;
    if (typeof c.url === "string" && typeof c.token === "string") return { url: c.url, token: c.token };
  } catch {
    // reported below
  }
  throw new CliError(`${path} is not a valid configuration file. Run \`aegis login\` again.`);
}

/** Written to a new 0600 file and renamed, so the token is never readable by others, even briefly. */
export async function writeConfig(env: Env, c: Credentials): Promise<string> {
  const path = configPath(env);
  const tmp = `${path}.${randomUUID()}`;
  await mkdir(dirname(path), { recursive: true, mode: 0o700 });
  try {
    await writeFile(tmp, `${JSON.stringify(c, null, 2)}\n`, { mode: 0o600, flag: "wx" });
    await rename(tmp, path);
  } catch (e) {
    await rm(tmp, { force: true });
    throw e;
  }
  return path;
}

/**
 * A stored token is only ever sent to the server it was stored for. Without
 * this, setting AEGIS_URL alone would hand the token to a different host.
 */
export async function credentials(env: Env): Promise<Credentials> {
  const url = env.AEGIS_URL ? normalizeUrl(env.AEGIS_URL) : null;
  const token = env.AEGIS_TOKEN?.trim() || null;
  if (url && token) return { url, token };
  const stored = await readConfig(env);
  if (token) {
    if (stored) return { url: stored.url, token };
    throw new CliError("AEGIS_TOKEN is set but AEGIS_URL is not.");
  }
  if (!stored) throw new CliError("Not signed in. Run `aegis login`, or set AEGIS_URL and AEGIS_TOKEN.");
  if (url && url !== stored.url)
    throw new CliError(
      `AEGIS_URL is ${url}, but the stored token belongs to ${stored.url}. Set AEGIS_TOKEN too, or run \`aegis login\`.`,
    );
  return stored;
}
