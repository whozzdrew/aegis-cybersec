import { run } from "./cli";
import { ask, readStdin } from "./prompt";

// `aegis findings list | head` closes the pipe early; that is not an error.
process.stdout.on("error", (e: NodeJS.ErrnoException) => {
  if (e.code === "EPIPE") process.exit(process.exitCode ?? 0);
  throw e;
});

void run(process.argv.slice(2), {
  env: process.env,
  out: (s) => void process.stdout.write(s),
  err: (s) => void process.stderr.write(s),
  interactive: process.stdin.isTTY === true,
  ask,
  readStdin,
}).then((code) => {
  process.exitCode = code;
});
