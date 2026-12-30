import { isWithin, normalizeHostname } from "@aegis/core";
import type { Config } from "./config";

/**
 * A short list of conventional names. Each costs two DNS queries to the
 * configured resolver and none to the target. This is deliberately not a brute
 * force: certificate transparency finds far more with far less noise.
 */
export const COMMON_LABELS =
  "www api app admin auth sso login id account portal dashboard dev staging stage test qa uat sandbox demo beta preprod internal intranet vpn remote gateway git gitlab jenkins ci registry grafana kibana prometheus status monitoring logs mail smtp imap webmail autodiscover mx cdn static assets media img files download upload docs help support blog shop store pay billing crm erp jira wiki confluence db backup ftp m mobile ws graphql old legacy".split(
    " ",
  );

export interface CtOutcome {
  status: "ok" | "disabled" | "unavailable";
  names: string[];
  detail: string;
}

/** Reads certificate transparency logs. A failure is reported, never hidden as "nothing found". */
export async function certificateTransparency(root: string, config: Config, signal: AbortSignal): Promise<CtOutcome> {
  if (!config.AEGIS_CT_ENABLED) return { status: "disabled", names: [], detail: "Turned off by AEGIS_CT_ENABLED." };
  const url = new URL("/", config.AEGIS_CT_URL);
  url.search = new URLSearchParams({ q: `%.${root}`, output: "json", exclude: "expired", deduplicate: "Y" }).toString();
  try {
    const res = await fetch(url, {
      signal: AbortSignal.any([signal, AbortSignal.timeout(45_000)]),
      headers: { "user-agent": "Aegis (attack surface monitoring)" },
    });
    if (!res.ok) return { status: "unavailable", names: [], detail: `${url.host} answered ${res.status}.` };
    const names = new Set<string>();
    for (const row of JSON.parse(await readLimited(res, 32 << 20)) as { name_value?: string }[])
      for (const raw of String(row.name_value ?? "").split("\n")) {
        const n = normalizeHostname(raw.replace(/^\*\./, ""));
        if (n && isWithin(n, root)) names.add(n);
      }
    return { status: "ok", names: [...names], detail: `${names.size} names in unexpired certificates.` };
  } catch (e) {
    signal.throwIfAborted();
    const timeout = e instanceof Error && e.name === "TimeoutError";
    return {
      status: "unavailable",
      names: [],
      detail: timeout ? `${url.host} did not answer within 45 seconds.` : `${url.host} could not be read.`,
    };
  }
}

async function readLimited(res: Response, max: number) {
  const parts: Uint8Array[] = [];
  let n = 0;
  for await (const chunk of res.body ?? []) {
    n += chunk.length;
    if (n > max) throw new Error("response too large");
    parts.push(chunk);
  }
  return Buffer.concat(parts).toString("utf8");
}
