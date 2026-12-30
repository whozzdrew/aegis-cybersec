import { existsSync } from "node:fs";
import { resolve } from "node:path";
import cookie from "@fastify/cookie";
import rateLimit from "@fastify/rate-limit";
import fastifyStatic from "@fastify/static";
import Fastify, { type FastifyError } from "fastify";
import { type Config, loadConfig } from "./config";
import { type App, createApp } from "./context";
import { migrate } from "./db";
import { HttpError, openApi, Router } from "./http";
import { accountRoutes } from "./routes/account";
import { operationRoutes } from "./routes/operations";
import { surfaceRoutes } from "./routes/surface";

export const VERSION = "0.1.0";

export async function buildApi(app: App) {
  const { config, db } = app;
  const f = Fastify({
    trustProxy: config.AEGIS_TRUST_PROXY,
    bodyLimit: 256 * 1024,
    logger:
      config.LOG_LEVEL === "silent"
        ? false
        : { level: config.LOG_LEVEL, redact: ["req.headers.authorization", "req.headers.cookie"] },
  });
  await f.register(cookie);
  await f.register(rateLimit, {
    max: 600,
    timeWindow: "1 minute",
    errorResponseBuilder: (_r, c) => new HttpError(429, "rate_limited", `Too many requests. Try again in ${c.after}.`),
  });

  f.addHook("onSend", async (req, reply) => {
    reply
      .header("x-content-type-options", "nosniff")
      .header("referrer-policy", "same-origin")
      .header("x-frame-options", "DENY");
    reply.header(
      "content-security-policy",
      "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    );
    if (config.AEGIS_PUBLIC_URL.startsWith("https:")) reply.header("strict-transport-security", "max-age=31536000");
    if (req.url.startsWith("/api/")) reply.header("cache-control", "no-store");
  });

  f.setErrorHandler((e: FastifyError | HttpError, req, reply) => {
    if (e instanceof HttpError) return reply.code(e.status).send({ error: { code: e.code, message: e.message } });
    const status = e.statusCode ?? 500;
    if (status < 500) return reply.code(status).send({ error: { code: "invalid", message: e.message } });
    req.log.error(e);
    return reply
      .code(500)
      .send({ error: { code: "internal", message: "Something went wrong on the server. The error has been logged." } });
  });

  f.get("/healthz", async () => {
    await db.one("select 1");
    return { status: "ok", version: VERSION };
  });
  const r = new Router(f, app);
  accountRoutes(r, app);
  surfaceRoutes(r, app);
  operationRoutes(r, app);
  const doc = openApi(r.docs, VERSION);
  f.get("/api/openapi.json", async () => doc);

  const web = resolve(config.AEGIS_WEB_DIR ?? new URL("../../web/dist", import.meta.url).pathname);
  const hasWeb = existsSync(`${web}/index.html`);
  if (hasWeb)
    await f.register(fastifyStatic, {
      root: web,
      index: ["index.html"],
      setHeaders: (res, path) => {
        res.header("cache-control", path.includes("/assets/") ? "public, max-age=31536000, immutable" : "no-cache");
      },
    });
  f.setNotFoundHandler((req, reply) =>
    hasWeb && req.method === "GET" && !req.url.startsWith("/api/")
      ? reply.sendFile("index.html")
      : reply.code(404).send({ error: { code: "not_found", message: "There is nothing at this address." } }),
  );
  return f;
}

export async function startApi(config: Config) {
  const app = await createApp(config, { supervise: false });
  await migrate(app.db, console.log);
  const f = await buildApi(app);
  await f.listen({ host: config.HOST, port: config.PORT });
  return {
    app,
    close: async () => {
      await f.close();
      await app.close();
    },
  };
}

if (process.env.AEGIS_API !== "embedded") {
  const s = await startApi(loadConfig());
  for (const sig of ["SIGINT", "SIGTERM"] as const) process.once(sig, () => void s.close().then(() => process.exit(0)));
}
