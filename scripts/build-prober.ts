import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));

/** Compiles the prober and returns the binary's path. A binary, unlike `go run`, receives signals directly. */
export function buildProber() {
  const out = `${root}node_modules/.cache/aegis/prober`;
  try {
    execFileSync("go", ["build", "-o", out, "."], { cwd: `${root}prober`, stdio: ["ignore", "inherit", "inherit"] });
  } catch (e) {
    throw new Error(
      (e as NodeJS.ErrnoException).code === "ENOENT"
        ? "Go is needed to build the prober: https://go.dev/dl/"
        : "The prober did not compile.",
    );
  }
  return out;
}
