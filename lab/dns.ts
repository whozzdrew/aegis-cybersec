import { createSocket } from "node:dgram";
import { createServer, type Server, type Socket } from "node:net";
import packet, { type Answer, type Packet, type RecordType } from "dns-packet";

/** name -> type -> data, in dns-packet's shapes. */
export type Zone = Map<string, Map<string, unknown[]>>;
export type DnsMode = "ok" | "servfail" | "drop";

export interface DnsLog {
  name: string;
  type: string;
  transport: "udp" | "tcp";
}

const AA = packet.AUTHORITATIVE_ANSWER;

const exists = (zone: Zone, name: string) => zone.has(name) || [...zone.keys()].some((n) => n.endsWith(`.${name}`));

/** Follows CNAMEs the way a recursive resolver would, so the client sees the whole chain. */
export function answer(zone: Zone, name: string, type: string): { answers: Answer[]; rcode: 0 | 3 } {
  const answers: Answer[] = [];
  let at = name;
  for (let hops = 0; hops < 8; hops++) {
    // An empty non-terminal exists even though it has no records of its own, and hides any wildcard.
    const records = zone.get(at) ?? (exists(zone, at) ? undefined : zone.get(at.replace(/^[^.]+/, "*")));
    if (!records) return { answers, rcode: exists(zone, at) ? 0 : 3 };
    const cname = records.get("CNAME")?.[0] as string | undefined;
    if (cname && type !== "CNAME") {
      answers.push({ name: at, type: "CNAME", ttl: 5, data: cname });
      at = cname;
      continue;
    }
    for (const data of records.get(type) ?? []) answers.push({ name: at, type, ttl: 5, data } as Answer);
    break;
  }
  return { answers, rcode: 0 };
}

export async function startDns(
  port: number,
  zone: () => Zone,
  mode: () => DnsMode,
  log: (q: DnsLog) => void,
  host = "127.0.0.1",
) {
  const respond = (msg: Buffer, transport: "udp" | "tcp"): Buffer | null => {
    let q: Packet;
    try {
      q = packet.decode(msg);
    } catch {
      return null;
    }
    const question = q.questions?.[0];
    if (!question) return null;
    log({ name: question.name.toLowerCase(), type: question.type, transport });
    if (mode() === "drop") return null;
    const { answers, rcode } =
      mode() === "servfail"
        ? { answers: [], rcode: 2 }
        : answer(zone(), question.name.toLowerCase(), question.type as RecordType);
    // The low four bits of the flags are the response code.
    const encode = (a: Answer[], tc: number) =>
      packet.encode({
        type: "response",
        id: q.id,
        flags: AA | packet.RECURSION_AVAILABLE | tc | rcode,
        questions: [question],
        answers: a,
      });
    const full = encode(answers, 0);
    return transport === "udp" && full.length > 1232 ? encode([], packet.TRUNCATED_RESPONSE) : full;
  };

  const udp = createSocket("udp4");
  udp.on("message", (m, from) => {
    const r = respond(m, "udp");
    if (r) udp.send(r, from.port, from.address);
  });
  await new Promise<void>((ok, no) => udp.once("error", no).bind(port, host, ok));

  const open = new Set<Socket>();
  const tcp: Server = createServer((s) => {
    open.add(s);
    s.on("close", () => open.delete(s)).on("error", () => s.destroy());
    let buf = Buffer.alloc(0);
    s.on("data", (d) => {
      buf = Buffer.concat([buf, d]);
      while (buf.length >= 2 && buf.length >= 2 + buf.readUInt16BE(0)) {
        const n = buf.readUInt16BE(0);
        const r = respond(buf.subarray(2, 2 + n), "tcp");
        buf = buf.subarray(2 + n);
        if (r) s.write(Buffer.concat([Buffer.from([r.length >> 8, r.length & 255]), r]));
      }
    });
  });
  await new Promise<void>((ok, no) => tcp.once("error", no).listen(port, host, ok));

  return async () => {
    for (const s of open) s.destroy();
    await Promise.all([new Promise<void>((ok) => udp.close(ok)), new Promise((ok) => tcp.close(ok))]);
  };
}
