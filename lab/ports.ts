// Fake non-web services for the deliberately flawed part of the lab, so the
// port scanner has something to find. Each speaks just enough of its protocol
// for the prober's probe to recognise it, and holds no data at all.
//
// A port already taken on the machine is skipped rather than fatal: a
// developer running a real Redis should still be able to start the lab.
import { createServer, type Server } from "node:net";

export interface FakeService {
  port: number;
  service: string;
  /** Answer for a line the client sent, or null to stay silent. */
  reply(line: string): string | null;
}

export const FAKE_SERVICES: FakeService[] = [
  {
    port: 6379,
    service: "redis",
    // An unauthenticated Redis answers PING with +PONG. One that wants a
    // password answers -NOAUTH, which is what a well-configured host does.
    reply: (line) => (line.toUpperCase().startsWith("PING") ? "+PONG\r\n" : "-ERR unknown command\r\n"),
  },
  {
    port: 11211,
    service: "memcached",
    reply: (line) => (line.toLowerCase().startsWith("version") ? "VERSION 1.6.9\r\n" : "ERROR\r\n"),
  },
];

export async function startFakeServices(host: string, skip: (port: number, why: string) => void) {
  const servers: Server[] = [];
  for (const s of FAKE_SERVICES) {
    const server = createServer((socket) => {
      socket.on("error", () => socket.destroy());
      socket.on("data", (d) => {
        const answer = s.reply(d.toString("latin1").trim());
        if (answer) socket.write(answer);
      });
    });
    server.on("error", () => {});
    const started = await new Promise<boolean>((ok) => {
      server.once("error", (e: NodeJS.ErrnoException) => {
        skip(s.port, e.code === "EADDRINUSE" ? "already in use on this machine" : (e.code ?? e.message));
        ok(false);
      });
      server.listen(s.port, host, () => ok(true));
    });
    if (started) servers.push(server);
  }
  return async () => {
    await Promise.all(servers.map((s) => new Promise((ok) => s.close(ok))));
  };
}
