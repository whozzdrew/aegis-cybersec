import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { z } from "zod";
import type { Actor } from "./audit";
import type { App } from "./context";
import { sha256 } from "./crypto";

export const ROLES = ["viewer", "analyst", "admin", "owner"] as const;
export type Role = (typeof ROLES)[number];
export const roleAtLeast = (r: Role, min: Role) => ROLES.indexOf(r) >= ROLES.indexOf(min);

export class HttpError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
  ) {
    super(message);
  }
}
export const notFound = (what: string) => new HttpError(404, "not_found", `${what} was not found.`);

export const SESSION_COOKIE = "aegis_session";

type Schema = z.ZodType | undefined;
type Out<S extends Schema> = S extends z.ZodType ? z.output<S> : undefined;

export interface Ctx<P extends Schema, Q extends Schema, B extends Schema> {
  req: FastifyRequest;
  reply: FastifyReply;
  params: Out<P>;
  query: Out<Q>;
  body: Out<B>;
  actor: Actor;
  user: { id: string; email: string; name: string } | null;
  /** Set on organization routes, after membership has been checked. */
  orgId: string;
  role: Role;
}

interface Def<P extends Schema, Q extends Schema, B extends Schema> {
  /** "public", "user" (any signed-in person) or the minimum role in :org */
  auth: "public" | "user" | Role;
  summary: string;
  tag: string;
  params?: P;
  query?: Q;
  body?: B;
  /** Only for a signed-in person: an API token must not be able to extend its own reach. */
  personal?: boolean;
  limit?: { max: number; timeWindow: string };
  handler: (c: Ctx<P, Q, B>) => Promise<unknown>;
}

interface Documented {
  method: string;
  path: string;
  def: Def<Schema, Schema, Schema>;
}

/** Registers a route together with its authorization, validation and OpenAPI entry, so none can be forgotten. */
export class Router {
  readonly docs: Documented[] = [];
  constructor(
    private readonly f: FastifyInstance,
    private readonly app: App,
  ) {}

  add<P extends Schema = undefined, Q extends Schema = undefined, B extends Schema = undefined>(
    method: "GET" | "POST" | "PATCH" | "DELETE",
    path: string,
    def: Def<P, Q, B>,
  ) {
    this.docs.push({ method, path, def: def as unknown as Documented["def"] });
    this.f.route({
      method,
      url: `/api/v1${path}`,
      config: def.limit ? { rateLimit: def.limit } : {},
      handler: async (req, reply) => {
        const who = await this.authorize(req, method, def.auth, def.personal);
        const c = {
          req,
          reply,
          ...who,
          params: def.params ? parse(def.params, req.params, "path") : undefined,
          query: def.query ? parse(def.query, req.query, "query") : undefined,
          body: def.body ? parse(def.body, req.body ?? {}, "body") : undefined,
        } as Ctx<P, Q, B>;
        const out = await def.handler(c);
        if (reply.sent) return reply;
        return out === undefined ? reply.code(204).send() : out;
      },
    });
  }

  private async authorize(req: FastifyRequest, method: string, need: "public" | "user" | Role, personal = false) {
    const none = { user: null, orgId: "", role: "viewer" as Role, actor: { label: "anonymous", ip: req.ip } };
    if (need === "public") return none;
    const orgParam = (req.params as { org?: string }).org;
    if (orgParam !== undefined && !z.uuid().safeParse(orgParam).success) throw notFound("The organization");

    const bearer = /^Bearer (.+)$/.exec(req.headers.authorization ?? "")?.[1];
    if (bearer) {
      const t = await this.app.db.one(
        "update api_tokens set last_used_at = now() where token_hash = $1 and (expires_at is null or expires_at > now()) returning *",
        [sha256(bearer)],
      );
      if (!t) throw new HttpError(401, "invalid_token", "The API token is invalid, expired or revoked.");
      if (need === "user" || (orgParam && t.orgId !== orgParam)) throw notFound("The organization");
      if (!roleAtLeast(t.role, need))
        throw new HttpError(403, "forbidden", `This action needs the ${need} role. The token has ${t.role}.`);
      if (personal) throw new HttpError(403, "forbidden", "API tokens cannot do this. Sign in to the web app.");
      return {
        user: null,
        orgId: t.orgId as string,
        role: t.role as Role,
        actor: { label: `token:${t.name}`, ip: req.ip },
      };
    }

    const cookie = req.cookies[SESSION_COOKIE];
    const user =
      cookie &&
      (await this.app.db.one(
        "select u.id, u.email, u.name from sessions s join users u on u.id = s.user_id where s.token_hash = $1 and s.expires_at > now()",
        [sha256(cookie)],
      ));
    if (!user) throw new HttpError(401, "signed_out", "Sign in to continue.");
    // SameSite=Strict already blocks cross-site requests; this covers sibling subdomains too.
    if (method !== "GET" && req.headers.origin !== new URL(this.app.config.AEGIS_PUBLIC_URL).origin)
      throw new HttpError(
        403,
        "bad_origin",
        "The request did not come from the Aegis web app. Check AEGIS_PUBLIC_URL.",
      );
    const base = {
      user: user as { id: string; email: string; name: string },
      actor: { label: user.email as string, ip: req.ip },
    };
    if (need === "user") return { ...base, orgId: "", role: "viewer" as Role };
    const m = await this.app.db.one("select role from memberships where org_id = $1 and user_id = $2", [
      orgParam,
      user.id,
    ]);
    if (!m) throw notFound("The organization"); // do not reveal that it exists
    if (!roleAtLeast(m.role, need))
      throw new HttpError(403, "forbidden", `This action needs the ${need} role. You have ${m.role}.`);
    return { ...base, orgId: orgParam as string, role: m.role as Role };
  }
}

function parse(s: z.ZodType, v: unknown, where: string) {
  const r = s.safeParse(v);
  if (r.success) return r.data;
  if (where === "path") throw notFound("The resource");
  throw new HttpError(
    400,
    "invalid",
    r.error.issues.map((i) => (i.path.length ? `${i.path.join(".")}: ${i.message}` : i.message)).join("; "),
  );
}

export function openApi(docs: Documented[], version: string) {
  const paths: Record<string, Record<string, unknown>> = {};
  for (const { method, path, def } of docs) {
    const p = `/api/v1${path.replace(/:(\w+)/g, "{$1}")}`;
    const q = def.query
      ? (z.toJSONSchema(def.query, { io: "input", unrepresentable: "any" }) as {
          properties?: Record<string, unknown>;
          required?: string[];
        })
      : {};
    paths[p] ??= {};
    paths[p][method.toLowerCase()] = {
      summary: def.summary,
      tags: [def.tag],
      description:
        def.auth === "public"
          ? "No authentication."
          : def.auth === "user"
            ? "Requires a browser session."
            : `Requires the ${def.auth} role or higher${def.personal ? " and a browser session" : ""}.`,
      security:
        def.auth === "public"
          ? []
          : def.auth === "user" || def.personal
            ? [{ session: [] }]
            : [{ token: [] }, { session: [] }],
      parameters: [
        ...[...path.matchAll(/:(\w+)/g)].map((m) => ({
          name: m[1],
          in: "path",
          required: true,
          schema: { type: "string" },
        })),
        ...Object.entries(q.properties ?? {}).map(([name, schema]) => ({
          name,
          in: "query",
          required: q.required?.includes(name) ?? false,
          schema,
        })),
      ],
      ...(def.body
        ? {
            requestBody: {
              required: true,
              content: {
                "application/json": { schema: z.toJSONSchema(def.body, { io: "input", unrepresentable: "any" }) },
              },
            },
          }
        : {}),
      responses: {
        200: { description: "Success" },
        default: {
          description: "Error",
          content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } },
        },
      },
    };
  }
  return {
    openapi: "3.1.0",
    info: { title: "Aegis API", version, license: { name: "Apache-2.0" } },
    paths,
    components: {
      securitySchemes: {
        token: { type: "http", scheme: "bearer" },
        session: { type: "apiKey", in: "cookie", name: SESSION_COOKIE },
      },
      schemas: {
        Error: {
          type: "object",
          properties: {
            error: { type: "object", properties: { code: { type: "string" }, message: { type: "string" } } },
          },
        },
      },
    },
  };
}
