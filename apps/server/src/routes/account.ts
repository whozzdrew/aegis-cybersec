import nodemailer from "nodemailer";
import { z } from "zod";
import { audit } from "../audit";
import type { App } from "../context";
import {
  checkPassword,
  generateRecoveryCodes,
  generateTotpSecret,
  hashPassword,
  open,
  randomToken,
  seal,
  sha256,
  totpUri,
  verifyTotp,
} from "../crypto";
import type { Sql } from "../db";
import { type Ctx, HttpError, notFound, ROLES, type Router, SESSION_COOKIE } from "../http";

const email = z
  .email("Enter a valid email address.")
  .max(254)
  .transform((s) => s.toLowerCase());
const password = z.string().min(12, "Use at least 12 characters.").max(200);
const name = z.string().trim().min(1, "Enter a name.").max(100);
const org = z.object({ org: z.uuid() });
const strict = { max: 10, timeWindow: "5 minutes" };
const SESSION_DAYS = 14;

export function accountRoutes(r: Router, app: App) {
  const { db, config } = app;

  // The per-address limit does not stop guessing from many addresses at one account.
  const attempts = new Map<string, { n: number; until: number }>();
  async function guarded(who: string, check: () => Promise<boolean>) {
    const now = Date.now();
    if (attempts.size > 10_000) for (const [k, a] of attempts) if (a.until <= now) attempts.delete(k);
    const a = attempts.get(who);
    const live = a && a.until > now ? a : { n: 0, until: now + 15 * 60_000 };
    if (live.n >= 10)
      throw new HttpError(
        429,
        "too_many_attempts",
        "Too many failed attempts for this account. Try again in 15 minutes.",
      );
    live.n++; // counted before checking, so parallel guesses do not slip through
    attempts.set(who, live);
    const ok = await check();
    if (ok) attempts.delete(who);
    return ok;
  }
  const secure = config.AEGIS_PUBLIC_URL.startsWith("https:");

  async function signIn(sql: Sql, c: Pick<Ctx<undefined, undefined, undefined>, "reply">, userId: string) {
    const token = randomToken();
    await sql.run(
      "insert into sessions (token_hash, user_id, expires_at) values ($1,$2, now() + make_interval(days => $3))",
      [sha256(token), userId, SESSION_DAYS],
    );
    c.reply.setCookie(SESSION_COOKIE, token, {
      path: "/",
      httpOnly: true,
      sameSite: "strict",
      secure,
      maxAge: SESSION_DAYS * 86_400,
    });
  }

  r.add("GET", "/status", {
    auth: "public",
    tag: "Account",
    summary: "Whether first-run setup is still needed",
    handler: async () => ({
      needsSetup: !(await db.one("select 1 from users limit 1")),
      emailConfigured: !!config.SMTP_URL,
    }),
  });

  r.add("POST", "/auth/setup", {
    auth: "public",
    tag: "Account",
    summary: "Create the first account and organization",
    limit: strict,
    body: z.object({ email, password, name, organization: name }),
    handler: async (c) => {
      const hash = await hashPassword(c.body.password);
      await db.tx(async (sql) => {
        await sql.run("select pg_advisory_xact_lock(4217002)"); // two setups cannot race
        if (await sql.one("select 1 from users limit 1"))
          throw new HttpError(409, "already_set_up", "Aegis is already set up. Sign in instead.");
        const u = await sql.one("insert into users (email, name, password_hash) values ($1,$2,$3) returning id", [
          c.body.email,
          c.body.name,
          hash,
        ]);
        const o = await sql.one("insert into organizations (name) values ($1) returning id", [c.body.organization]);
        await sql.run("insert into memberships (org_id, user_id, role) values ($1,$2,'owner')", [o?.id, u?.id]);
        await audit(sql, o?.id, { label: c.body.email, ip: c.req.ip }, "organization.created", c.body.organization);
        await signIn(sql, c, u?.id);
      });
      return { ok: true };
    },
  });

  // Checked for unknown emails too, so response time does not reveal who has an account.
  const decoy = hashPassword(randomToken());

  async function verifyMfaOrRecovery(sql: Sql, userId: string, secretEnc: string, hashes: string[], code: string) {
    const secret = open<string>(config.AEGIS_SECRET_KEY, secretEnc, userId);
    if (verifyTotp(secret, code)) return true;
    const normalized = code.trim().toUpperCase();
    const h = sha256(normalized);
    if (hashes.includes(h)) {
      const remaining = hashes.filter((x) => x !== h);
      await sql.run("update users set totp_recovery_hashes = $2 where id = $1", [userId, remaining]);
      return true;
    }
    return false;
  }

  r.add("POST", "/auth/login", {
    auth: "public",
    tag: "Account",
    summary: "Sign in",
    limit: strict,
    body: z.object({
      email,
      password: z.string().max(200),
      totpCode: z.string().trim().max(32).optional(),
    }),
    handler: async (c) => {
      const u = await db.one(
        "select id, password_hash, totp_enabled, totp_secret_enc, totp_recovery_hashes from users where email = $1",
        [c.body.email],
      );
      const ok = await guarded(c.body.email, async () =>
        checkPassword(c.body.password, u?.passwordHash ?? (await decoy)),
      );
      if (!u || !ok) throw new HttpError(401, "bad_credentials", "The email or password is incorrect.");
      if (u.totpEnabled && u.totpSecretEnc) {
        if (!c.body.totpCode) return { ok: false, mfaRequired: true };
        const mfaOk = await db.tx((sql) =>
          verifyMfaOrRecovery(sql, u.id, u.totpSecretEnc, u.totpRecoveryHashes ?? [], c.body.totpCode ?? ""),
        );
        if (!mfaOk)
          throw new HttpError(401, "invalid_mfa", "The authentication code is invalid or has already been used.");
      }
      await signIn(db, c, u.id);
      return { ok: true };
    },
  });

  r.add("POST", "/auth/logout", {
    auth: "user",
    tag: "Account",
    summary: "Sign out",
    handler: async (c) => {
      await db.run("delete from sessions where token_hash = $1", [sha256(c.req.cookies[SESSION_COOKIE] ?? "")]);
      c.reply.clearCookie(SESSION_COOKIE, { path: "/" });
    },
  });

  r.add("GET", "/me", {
    auth: "user",
    tag: "Account",
    summary: "The signed-in person and their organizations",
    handler: async (c) => {
      const row = await db.one<{ totpEnabled: boolean }>("select totp_enabled from users where id = $1", [c.user?.id]);
      return {
        user: c.user ? { ...c.user, mfaEnabled: !!row?.totpEnabled } : null,
        organizations: await db.all(
          "select o.id, o.name, o.paused, m.role from memberships m join organizations o on o.id = m.org_id where m.user_id = $1 order by o.name",
          [c.user?.id],
        ),
      };
    },
  });

  r.add("POST", "/auth/mfa/setup", {
    auth: "user",
    tag: "Account",
    summary: "Begin TOTP multi-factor authentication setup",
    handler: async (c) => {
      const userId = c.user!.id;
      const secret = generateTotpSecret();
      const enc = seal(config.AEGIS_SECRET_KEY, secret, userId);
      await db.run("update users set totp_secret_enc = $2, totp_enabled = false where id = $1", [userId, enc]);
      return { secret, otpauthUrl: totpUri(secret, c.user!.email) };
    },
  });

  r.add("POST", "/auth/mfa/enable", {
    auth: "user",
    tag: "Account",
    summary: "Verify a TOTP code to enable MFA and generate recovery codes",
    limit: strict,
    body: z.object({ code: z.string().trim().min(6).max(16) }),
    handler: async (c) => {
      const userId = c.user!.id;
      const u = await db.one("select totp_secret_enc from users where id = $1", [userId]);
      if (!u?.totpSecretEnc)
        throw new HttpError(400, "mfa_not_started", "Start MFA setup first before verifying a code.");
      const secret = open<string>(config.AEGIS_SECRET_KEY, u.totpSecretEnc, userId);
      if (!verifyTotp(secret, c.body.code))
        throw new HttpError(401, "invalid_mfa", "That 6-digit code did not match. Check your authenticator clock.");
      const { codes, hashes } = generateRecoveryCodes(8);
      await db.run("update users set totp_enabled = true, totp_recovery_hashes = $2 where id = $1", [userId, hashes]);
      return { ok: true, recoveryCodes: codes };
    },
  });

  r.add("POST", "/auth/mfa/disable", {
    auth: "user",
    tag: "Account",
    summary: "Disable TOTP multi-factor authentication",
    limit: strict,
    body: z.object({ password: z.string().max(200), code: z.string().trim().min(6).max(32) }),
    handler: async (c) => {
      const userId = c.user!.id;
      const u = await db.one(
        "select password_hash, totp_enabled, totp_secret_enc, totp_recovery_hashes from users where id = $1",
        [userId],
      );
      if (!u || !(await checkPassword(c.body.password, u.passwordHash)))
        throw new HttpError(401, "bad_credentials", "The password is incorrect.");
      if (!u.totpEnabled || !u.totpSecretEnc) return { ok: true };
      const mfaOk = await db.tx((sql) =>
        verifyMfaOrRecovery(sql, userId, u.totpSecretEnc, u.totpRecoveryHashes ?? [], c.body.code),
      );
      if (!mfaOk) throw new HttpError(401, "invalid_mfa", "The authentication code is invalid.");
      await db.run(
        "update users set totp_enabled = false, totp_secret_enc = null, totp_recovery_hashes = '{}' where id = $1",
        [userId],
      );
      return { ok: true };
    },
  });

  r.add("POST", "/auth/password", {
    auth: "user",
    tag: "Account",
    summary: "Change your password and sign out other sessions",
    limit: strict,
    body: z.object({ currentPassword: z.string().max(200), newPassword: password }),
    handler: async (c) => {
      const userId = c.user!.id;
      const u = await db.one("select password_hash from users where id = $1", [userId]);
      if (!u || !(await checkPassword(c.body.currentPassword, u.passwordHash)))
        throw new HttpError(401, "bad_credentials", "The current password is incorrect.");
      const nextHash = await hashPassword(c.body.newPassword);
      const currentSession = sha256(c.req.cookies[SESSION_COOKIE] ?? "");
      await db.tx(async (sql) => {
        await sql.run("update users set password_hash = $2 where id = $1", [userId, nextHash]);
        await sql.run("delete from sessions where user_id = $1 and token_hash <> $2", [userId, currentSession]);
      });
      return { ok: true };
    },
  });

  r.add("POST", "/auth/reset-request", {
    auth: "public",
    tag: "Account",
    summary: "Request a password reset link by email",
    limit: strict,
    body: z.object({ email }),
    handler: async (c) => {
      if (!config.SMTP_URL) return { ok: true };
      const u = await db.one("select id, email, name from users where email = $1", [c.body.email]);
      if (!u) return { ok: true };
      const token = randomToken();
      await db.run(
        "insert into password_resets (user_id, token_hash, expires_at) values ($1, $2, now() + interval '1 hour')",
        [u.id, sha256(token)],
      );
      const link = `${config.AEGIS_PUBLIC_URL}/reset-password/${token}`;
      try {
        const transport = nodemailer.createTransport(config.SMTP_URL);
        await transport.sendMail({
          from: config.SMTP_FROM,
          to: u.email,
          subject: "Aegis password reset",
          text: `Use this link within 1 hour to reset your Aegis password:\n\n${link}\n\nIf you did not request this, you can ignore this message.`,
        });
      } catch (e) {
        c.req.log.error(e, "failed to send password reset email");
      }
      return { ok: true };
    },
  });

  r.add("POST", "/auth/reset", {
    auth: "public",
    tag: "Account",
    summary: "Complete a password reset using a single-use token",
    limit: strict,
    body: z.object({ token: z.string().min(20).max(100), password }),
    handler: async (c) => {
      const hash = await hashPassword(c.body.password);
      await db.tx(async (sql) => {
        const row = await sql.one(
          "select id, user_id from password_resets where token_hash = $1 and used_at is null and expires_at > now() for update",
          [sha256(c.body.token)],
        );
        if (!row) throw new HttpError(400, "invalid_token", "This password reset link is invalid or has expired.");
        await sql.run("update password_resets set used_at = now() where id = $1", [row.id]);
        await sql.run("update users set password_hash = $2 where id = $1", [row.userId, hash]);
        await sql.run("delete from sessions where user_id = $1", [row.userId]);
      });
      return { ok: true };
    },
  });

  r.add("GET", "/auth/sessions", {
    auth: "user",
    tag: "Account",
    summary: "List active browser sessions for the current user",
    handler: async (c) => {
      const cur = sha256(c.req.cookies[SESSION_COOKIE] ?? "");
      const rows = await db.all(
        "select token_hash, created_at, expires_at from sessions where user_id = $1 and expires_at > now() order by created_at desc",
        [c.user!.id],
      );
      return rows.map((s) => ({
        current: s.tokenHash === cur,
        createdAt: s.createdAt,
        expiresAt: s.expiresAt,
      }));
    },
  });

  r.add("DELETE", "/auth/sessions", {
    auth: "user",
    tag: "Account",
    summary: "Revoke all other browser sessions for the current user",
    handler: async (c) => {
      const cur = sha256(c.req.cookies[SESSION_COOKIE] ?? "");
      const revoked = await db.run("delete from sessions where user_id = $1 and token_hash <> $2", [c.user!.id, cur]);
      return { revoked };
    },
  });

  r.add("GET", "/token", {
    auth: "viewer",
    tag: "Account",
    summary: "The organization an API token belongs to",
    handler: async (c) => ({
      role: c.role,
      organization: await db.one("select id, name from organizations where id = $1", [c.orgId]),
    }),
  });

  r.add("POST", "/orgs", {
    auth: "user",
    tag: "Organization",
    summary: "Create an organization",
    body: z.object({ name }),
    handler: async (c) =>
      db.tx(async (sql) => {
        const o = await sql.one("insert into organizations (name) values ($1) returning id, name", [c.body.name]);
        await sql.run("insert into memberships (org_id, user_id, role) values ($1,$2,'owner')", [o?.id, c.user?.id]);
        await audit(sql, o?.id, c.actor, "organization.created", c.body.name);
        return o;
      }),
  });

  r.add("PATCH", "/orgs/:org", {
    auth: "admin",
    tag: "Organization",
    summary: "Rename an organization or pause all scanning",
    params: org,
    body: z.object({ name: name.optional(), paused: z.boolean().optional() }),
    handler: async (c) =>
      db.tx(async (sql) => {
        const o = await sql.one(
          "update organizations set name = coalesce($2, name), paused = coalesce($3, paused) where id = $1 returning id, name, paused",
          [c.orgId, c.body.name ?? null, c.body.paused ?? null],
        );
        await audit(
          sql,
          c.orgId,
          c.actor,
          c.body.paused === undefined
            ? "organization.renamed"
            : c.body.paused
              ? "organization.paused"
              : "organization.resumed",
          o?.name,
          c.body,
        );
        return o;
      }),
  });

  r.add("GET", "/orgs/:org/members", {
    auth: "viewer",
    tag: "Organization",
    summary: "List members and pending invitations",
    params: org,
    handler: async (c) => ({
      members: await db.all(
        "select u.id, u.email, u.name, m.role, m.created_at from memberships m join users u on u.id = m.user_id where m.org_id = $1 order by m.role desc, u.name",
        [c.orgId],
      ),
      invites: await db.all(
        "select id, email, role, expires_at from invites where org_id = $1 and accepted_at is null and expires_at > now() order by created_at",
        [c.orgId],
      ),
    }),
  });

  const guardOwner = (c: { role: string }, target: string | undefined) => {
    if (target === "owner" && c.role !== "owner")
      throw new HttpError(403, "forbidden", "Only an owner can manage owners.");
  };

  r.add("POST", "/orgs/:org/invites", {
    auth: "admin",
    personal: true,
    tag: "Organization",
    summary: "Invite someone. The link is shown once.",
    params: org,
    body: z.object({ email, role: z.enum(ROLES) }),
    handler: async (c) => {
      guardOwner(c, c.body.role);
      const token = randomToken();
      await db.tx(async (sql) => {
        if (
          await sql.one(
            "select 1 from memberships m join users u on u.id = m.user_id where m.org_id = $1 and u.email = $2",
            [c.orgId, c.body.email],
          )
        )
          throw new HttpError(409, "already_member", `${c.body.email} is already a member.`);
        await sql.run("delete from invites where org_id = $1 and email = $2 and accepted_at is null", [
          c.orgId,
          c.body.email,
        ]);
        await sql.run(
          "insert into invites (org_id, email, role, token_hash, expires_at) values ($1,$2,$3,$4, now() + interval '7 days')",
          [c.orgId, c.body.email, c.body.role, sha256(token)],
        );
        await audit(sql, c.orgId, c.actor, "member.invited", c.body.email, { role: c.body.role });
      });
      return { url: `${config.AEGIS_PUBLIC_URL}/invite/${token}` };
    },
  });

  r.add("DELETE", "/orgs/:org/invites/:id", {
    auth: "admin",
    personal: true,
    tag: "Organization",
    summary: "Withdraw an invitation",
    params: org.extend({ id: z.uuid() }),
    handler: async (c) =>
      db.tx(async (sql) => {
        const i = await sql.one(
          "delete from invites where id = $1 and org_id = $2 and accepted_at is null returning email",
          [c.params.id, c.orgId],
        );
        if (!i) throw notFound("The invitation");
        await audit(sql, c.orgId, c.actor, "member.invite_withdrawn", i.email);
      }),
  });

  const findInvite = (sql: Sql, token: string, forUpdate = false) =>
    sql.one(
      `select i.*, o.name as organization, exists (select 1 from users u where u.email = i.email) as has_account from invites i join organizations o on o.id = i.org_id where i.token_hash = $1 and i.accepted_at is null and i.expires_at > now()${forUpdate ? " for update of i" : ""}`,
      [sha256(token)],
    );

  r.add("GET", "/invites/:token", {
    auth: "public",
    tag: "Account",
    summary: "Look up an invitation",
    params: z.object({ token: z.string().min(20).max(100) }),
    limit: { max: 30, timeWindow: "5 minutes" },
    handler: async (c) => {
      const i = await findInvite(db, c.params.token);
      if (!i) throw notFound("The invitation");
      return { email: i.email, role: i.role, organization: i.organization, hasAccount: i.hasAccount };
    },
  });

  r.add("POST", "/invites/:token", {
    auth: "public",
    tag: "Account",
    summary: "Accept an invitation",
    params: z.object({ token: z.string().min(20).max(100) }),
    limit: strict,
    body: z.object({ name: z.string().trim().max(100).optional(), password: z.string().max(200) }),
    handler: async (c) =>
      db.tx(async (sql) => {
        const i = await findInvite(sql, c.params.token, true);
        if (!i) throw notFound("The invitation");
        let u = await sql.one("select id, password_hash from users where email = $1", [i.email]);
        if (u) {
          const stored = u.passwordHash;
          if (!(await guarded(i.email, () => checkPassword(c.body.password, stored))))
            throw new HttpError(401, "bad_credentials", "The password is incorrect.");
        } else {
          const p = password.safeParse(c.body.password);
          if (!p.success || !c.body.name)
            throw new HttpError(400, "invalid", p.success ? "Enter a name." : "Use at least 12 characters.");
          u = await sql.one("insert into users (email, name, password_hash) values ($1,$2,$3) returning id", [
            i.email,
            c.body.name,
            await hashPassword(p.data),
          ]);
        }
        await sql.run("insert into memberships (org_id, user_id, role) values ($1,$2,$3) on conflict do nothing", [
          i.orgId,
          u?.id,
          i.role,
        ]);
        await sql.run("update invites set accepted_at = now() where id = $1", [i.id]);
        await audit(sql, i.orgId, { label: i.email, ip: c.req.ip }, "member.joined", i.email, { role: i.role });
        await signIn(sql, c, u?.id);
        return { ok: true };
      }),
  });

  const lastOwner = async (sql: Sql, orgId: string, userId: string) => {
    const owners = await sql.all("select user_id from memberships where org_id = $1 and role = 'owner' for update", [
      orgId,
    ]);
    if (owners.length === 1 && owners[0]?.userId === userId)
      throw new HttpError(409, "last_owner", "An organization needs at least one owner. Promote someone else first.");
  };
  const member = async (sql: Sql, orgId: string, userId: string) => {
    const m = await sql.one(
      "select m.role, u.email from memberships m join users u on u.id = m.user_id where m.org_id = $1 and m.user_id = $2",
      [orgId, userId],
    );
    if (!m) throw notFound("The member");
    return m;
  };

  r.add("PATCH", "/orgs/:org/members/:user", {
    auth: "admin",
    personal: true,
    tag: "Organization",
    summary: "Change a member's role",
    params: org.extend({ user: z.uuid() }),
    body: z.object({ role: z.enum(ROLES) }),
    handler: async (c) =>
      db.tx(async (sql) => {
        const m = await member(sql, c.orgId, c.params.user);
        guardOwner(c, m.role);
        guardOwner(c, c.body.role);
        if (m.role === "owner" && c.body.role !== "owner") await lastOwner(sql, c.orgId, c.params.user);
        await sql.run("update memberships set role = $3 where org_id = $1 and user_id = $2", [
          c.orgId,
          c.params.user,
          c.body.role,
        ]);
        const revoked = await sql.run(
          "delete from api_tokens where org_id = $1 and created_by = $2 and role > $3::member_role",
          [c.orgId, c.params.user, c.body.role],
        );
        await audit(sql, c.orgId, c.actor, "member.role_changed", m.email, {
          from: m.role,
          to: c.body.role,
          ...(revoked ? { tokensRevoked: revoked } : {}),
        });
      }),
  });

  r.add("DELETE", "/orgs/:org/members/:user", {
    auth: "admin",
    personal: true,
    tag: "Organization",
    summary: "Remove a member",
    params: org.extend({ user: z.uuid() }),
    handler: async (c) =>
      db.tx(async (sql) => {
        const m = await member(sql, c.orgId, c.params.user);
        guardOwner(c, m.role);
        await lastOwner(sql, c.orgId, c.params.user);
        await sql.run("delete from memberships where org_id = $1 and user_id = $2", [c.orgId, c.params.user]);
        const revoked = await sql.run("delete from api_tokens where org_id = $1 and created_by = $2", [
          c.orgId,
          c.params.user,
        ]);
        await audit(sql, c.orgId, c.actor, "member.removed", m.email, revoked ? { tokensRevoked: revoked } : {});
      }),
  });

  r.add("GET", "/orgs/:org/tokens", {
    auth: "admin",
    tag: "Organization",
    summary: "List API tokens",
    params: org,
    handler: (c) =>
      db.all(
        "select t.id, t.name, t.prefix, t.role, t.created_at, t.expires_at, t.last_used_at, u.email as created_by from api_tokens t join users u on u.id = t.created_by where t.org_id = $1 order by t.created_at desc",
        [c.orgId],
      ),
  });

  r.add("POST", "/orgs/:org/tokens", {
    auth: "admin",
    personal: true,
    tag: "Organization",
    summary: "Create an API token. The value is shown once.",
    params: org,
    body: z.object({
      name,
      role: z.enum(["viewer", "analyst", "admin"]),
      expiresInDays: z.number().int().min(1).max(365).nullable().default(90),
    }),
    handler: async (c) => {
      const token = `aegis_${randomToken()}`;
      await db.tx(async (sql) => {
        await sql.run(
          "insert into api_tokens (org_id, name, prefix, token_hash, role, expires_at, created_by) values ($1,$2,$3,$4,$5, now() + make_interval(days => $6), $7)",
          [c.orgId, c.body.name, token.slice(0, 12), sha256(token), c.body.role, c.body.expiresInDays, c.user?.id],
        );
        await audit(sql, c.orgId, c.actor, "token.created", c.body.name, {
          role: c.body.role,
          expiresInDays: c.body.expiresInDays,
        });
      });
      return { token };
    },
  });

  r.add("DELETE", "/orgs/:org/tokens/:id", {
    auth: "admin",
    tag: "Organization",
    summary: "Revoke an API token",
    params: org.extend({ id: z.uuid() }),
    handler: async (c) =>
      db.tx(async (sql) => {
        const t = await sql.one("delete from api_tokens where id = $1 and org_id = $2 returning name", [
          c.params.id,
          c.orgId,
        ]);
        if (!t) throw notFound("The token");
        await audit(sql, c.orgId, c.actor, "token.revoked", t.name);
      }),
  });
}
