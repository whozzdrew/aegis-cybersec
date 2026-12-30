import { createInterface } from "node:readline/promises";
import { Writable } from "node:stream";
import { CliError } from "./errors";

/** Asks on stderr, so stdout stays clean for --json. */
export async function ask(question: string, opts: { hidden?: boolean } = {}): Promise<string> {
  let muted = false;
  const output = new Writable({
    write(chunk, _enc, done) {
      if (!muted) process.stderr.write(chunk);
      done();
    },
  });
  const rl = createInterface({ input: process.stdin, output, terminal: true });
  const stop = new AbortController();
  rl.once("SIGINT", () => stop.abort());
  rl.once("close", () => stop.abort());
  try {
    const answer = rl.question(question, { signal: stop.signal });
    muted = opts.hidden ?? false;
    return (await answer).trim();
  } catch (e) {
    if (stop.signal.aborted) throw new CliError("Cancelled.");
    throw e;
  } finally {
    rl.close();
    if (opts.hidden) process.stderr.write("\n");
  }
}

export async function readStdin(): Promise<string> {
  let s = "";
  process.stdin.setEncoding("utf8");
  for await (const chunk of process.stdin) {
    s += chunk;
    if (s.length > 10_000) break;
  }
  return s.trim();
}
