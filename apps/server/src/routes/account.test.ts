import cookie from "@fastify/cookie";
import Fastify from "fastify";
import { describe, expect, it } from "vitest";
import { setAuditKey } from "../audit";
import type { Config } from "../config";
import type { App } from "../context";
import { hashPassword, randomToken, sha256, totpCode } from "../crypto";
import type { Db, Row, Sql } from "../db";
import { HttpError, Router, SESSION_COOKIE } from "../http";
import { accountRoutes } from "./account";

interface UserState {
  id: string;
  email: string;
  name: string;
  passwordHash: string;
  totpEnabled: boolean;
  totpSecretEnc: string | null;
  totpPendingEnc: string | null;
  totpRecoveryHashes: string[];
  totpLastStep: number | null;
}

function createFakeDb(initialUser: UserState, orgId: string) {
  const users = new Map<string, UserState>([[initialUser.id, { ...initialUser }]]);
  const sessions = new Map<string, { tokenHash: string; userId: string; createdAt: Date; expiresAt: Date }>();
  const tokens = new Map<string, { id: string; orgId: string; createdBy: string }>();
  const resets = new Map<
    string,
    { id: string; userId: string; tokenHash: string; createdAt: Date; expiresAt: Date; usedAt: Date | null }
  >();
  const audits: { orgId: string; seq: number; action: string; target: string; detail: unknown; hash: string }[] = [];

  const sql: Sql = {
    async all<T = Row>(q: string, p: unknown[] = []): Promise<T[]> {
      const s = q.replace(/\s+/g, " ").trim().toLowerCase();
      if (s.startsWith("select org_id from memberships where user_id = $1")) {
        return (users.has(String(p[0])) ? [{ orgId }] : []) as T[];
      }
      if (s.startsWith("select token_hash, created_at, expires_at from sessions")) {
        const uid = String(p[0]);
        return [...sessions.values()].filter((x) => x.userId === uid) as T[];
      }
      return [];
    },
    async one<T = Row>(q: string, p: unknown[] = []): Promise<T | null> {
      const s = q.replace(/\s+/g, " ").trim().toLowerCase();
      if (s.startsWith("select u.id, u.email, u.name from sessions")) {
        const sess = sessions.get(String(p[0]));
        if (!sess) return null;
        const u = users.get(sess.userId);
        return (u ? { id: u.id, email: u.email, name: u.name } : null) as T | null;
      }
      if (s.includes("from users where email = $1")) {
        const u = [...users.values()].find((x) => x.email === String(p[0]));
        return (u ? { ...u } : null) as T | null;
      }
      if (s.startsWith("select") && s.includes("from users where id = $1")) {
        const u = users.get(String(p[0]));
        return (u ? { ...u } : null) as T | null;
      }
      if (s.startsWith("update users set password_hash = $2 where id = $1 returning email")) {
        const u = users.get(String(p[0]));
        if (!u) return null;
        u.passwordHash = String(p[1]);
        return { email: u.email } as T;
      }
      if (s.startsWith("select seq, hash from audit_log")) {
        const last = audits.filter((a) => a.orgId === String(p[0])).at(-1);
        return (last ? { seq: last.seq, hash: last.hash } : null) as T | null;
      }
      if (s.startsWith("select 1 from password_resets where user_id = $1")) {
        const uid = String(p[0]);
        const hit = [...resets.values()].find(
          (r) => r.userId === uid && r.createdAt.getTime() > Date.now() - 5 * 60_000,
        );
        return (hit ? { "?column?": 1 } : null) as T | null;
      }
      if (s.startsWith("select id, user_id from password_resets where token_hash = $1")) {
        const hit = [...resets.values()].find(
          (r) => r.tokenHash === String(p[0]) && r.usedAt === null && r.expiresAt.getTime() > Date.now(),
        );
        return (hit ? { id: hit.id, userId: hit.userId } : null) as T | null;
      }
      return null;
    },
    async run(q: string, p: unknown[] = []): Promise<number> {
      const s = q.replace(/\s+/g, " ").trim().toLowerCase();
      if (s.startsWith("select pg_advisory_xact_lock")) return 1;
      if (s.startsWith("insert into sessions")) {
        const tokenHash = String(p[0]);
        sessions.set(tokenHash, {
          tokenHash,
          userId: String(p[1]),
          createdAt: new Date(),
          expiresAt: new Date(Date.now() + 86_400_000),
        });
        return 1;
      }
      if (s.startsWith("delete from sessions where user_id = $1 and token_hash <> $2")) {
        const [uid, keep] = [String(p[0]), String(p[1])];
        let n = 0;
        for (const [k, v] of sessions) {
          if (v.userId === uid && k !== keep) {
            sessions.delete(k);
            n++;
          }
        }
        return n;
      }
      if (s.startsWith("delete from sessions where user_id = $1")) {
        const uid = String(p[0]);
        let n = 0;
        for (const [k, v] of sessions) {
          if (v.userId === uid) {
            sessions.delete(k);
            n++;
          }
        }
        return n;
      }
      if (s.startsWith("delete from api_tokens where created_by = $1")) {
        const uid = String(p[0]);
        let n = 0;
        for (const [k, v] of tokens) {
          if (v.createdBy === uid) {
            tokens.delete(k);
            n++;
          }
        }
        return n;
      }
      if (s.startsWith("update users set totp_pending_enc = $2 where id = $1 and not totp_enabled")) {
        const u = users.get(String(p[0]));
        if (!u || u.totpEnabled) return 0;
        u.totpPendingEnc = String(p[1]);
        return 1;
      }
      if (
        s.startsWith(
          "update users set totp_enabled = true, totp_secret_enc = totp_pending_enc, totp_pending_enc = null",
        )
      ) {
        const u = users.get(String(p[0]));
        if (!u) return 0;
        u.totpEnabled = true;
        u.totpSecretEnc = u.totpPendingEnc;
        u.totpPendingEnc = null;
        u.totpRecoveryHashes = [...(p[1] as string[])];
        u.totpLastStep = Number(p[2]);
        return 1;
      }
      if (s.startsWith("update users set totp_last_step = $2 where id = $1")) {
        const u = users.get(String(p[0]));
        if (!u) return 0;
        u.totpLastStep = Number(p[1]);
        return 1;
      }
      if (s.startsWith("update users set totp_recovery_hashes = array_remove")) {
        const u = users.get(String(p[0]));
        const h = String(p[1]);
        if (!u?.totpRecoveryHashes.includes(h)) return 0;
        u.totpRecoveryHashes = u.totpRecoveryHashes.filter((x) => x !== h);
        return 1;
      }
      if (s.startsWith("update users set totp_enabled = false")) {
        const u = users.get(String(p[0]));
        if (!u) return 0;
        u.totpEnabled = false;
        u.totpSecretEnc = null;
        u.totpPendingEnc = null;
        u.totpRecoveryHashes = [];
        u.totpLastStep = null;
        return 1;
      }
      if (s.startsWith("update users set password_hash = $2 where id = $1")) {
        const u = users.get(String(p[0]));
        if (!u) return 0;
        u.passwordHash = String(p[1]);
        return 1;
      }
      if (s.startsWith("update password_resets set used_at = now() where user_id = $1 and used_at is null")) {
        let n = 0;
        for (const r of resets.values()) {
          if (r.userId === String(p[0]) && r.usedAt === null) {
            r.usedAt = new Date();
            n++;
          }
        }
        return n;
      }
      if (s.startsWith("insert into password_resets")) {
        const id = randomToken(8);
        resets.set(id, {
          id,
          userId: String(p[0]),
          tokenHash: String(p[1]),
          createdAt: new Date(),
          expiresAt: new Date(Date.now() + 3_600_000),
          usedAt: null,
        });
        return 1;
      }
      if (s.startsWith("insert into audit_log")) {
        audits.push({
          orgId: String(p[0]),
          seq: Number(p[1]),
          action: String(p[4]),
          target: String(p[5]),
          detail: JSON.parse(String(p[6])),
          hash: String(p[9]),
        });
        return 1;
      }
      return 0;
    },
  } as unknown as Sql;

  const db = Object.assign(Object.create(sql), sql, {
    tx: async <T>(fn: (s: Sql) => Promise<T>) => fn(sql),
    close: async () => {},
  }) as unknown as Db;

  return { db, users, sessions, tokens, resets, audits };
}

async function setupHarness() {
  const secretKey = Buffer.alloc(32, 9).toString("base64");
  setAuditKey(secretKey);
  const userId = "11111111-1111-4111-8111-111111111111";
  const orgId = "22222222-2222-4222-8222-222222222222";
  const initialPw = "correct-horse-battery-staple";
  const store = createFakeDb(
    {
      id: userId,
      email: "drew@example.com",
      name: "Drew",
      passwordHash: await hashPassword(initialPw),
      totpEnabled: false,
      totpSecretEnc: null,
      totpPendingEnc: null,
      totpRecoveryHashes: [],
      totpLastStep: null,
    },
    orgId,
  );

  const sessionToken = randomToken();
  store.sessions.set(sha256(sessionToken), {
    tokenHash: sha256(sessionToken),
    userId,
    createdAt: new Date(),
    expiresAt: new Date(Date.now() + 86_400_000),
  });
  store.tokens.set("tok-1", { id: "tok-1", orgId, createdBy: userId });

  const config = {
    AEGIS_SECRET_KEY: secretKey,
    AEGIS_PUBLIC_URL: "http://localhost:8080",
    AEGIS_TRUST_PROXY: ["127.0.0.0/8"],
    SMTP_URL: undefined,
    SMTP_FROM: "Aegis <aegis@localhost>",
  } as unknown as Config;

  const f = Fastify({ trustProxy: ["127.0.0.0/8"] });
  await f.register(cookie);
  f.setErrorHandler((e, _req, reply) => {
    if (e instanceof HttpError) return reply.code(e.status).send({ error: { code: e.code, message: e.message } });
    return reply.code(500).send({ error: { code: "internal", message: String(e) } });
  });
  const app = { config, db: store.db } as unknown as App;
  const r = new Router(f, app);
  accountRoutes(r, app);
  await f.ready();

  const authHeaders = {
    origin: "http://localhost:8080",
    cookie: `${SESSION_COOKIE}=${sessionToken}`,
  };

  return { f, store, userId, initialPw, sessionToken, authHeaders };
}

describe("account security hardening", () => {
  it("prevents /auth/mfa/setup from disabling active MFA, blocks TOTP replay, and consumes recovery codes once", async () => {
    const { f, store, userId, initialPw, authHeaders } = await setupHarness();

    // 1. Setup stores pending secret only; MFA remains disabled until verified.
    const setupRes = await f.inject({
      method: "POST",
      url: "/api/v1/auth/mfa/setup",
      headers: authHeaders,
      payload: {},
    });
    expect(setupRes.statusCode).toBe(200);
    const { secret } = setupRes.json<{ secret: string; otpauthUrl: string }>();
    expect(store.users.get(userId)?.totpEnabled).toBe(false);
    expect(store.users.get(userId)?.totpSecretEnc).toBeNull();
    expect(store.users.get(userId)?.totpPendingEnc).toBeTruthy();

    // 2. Enable promotes pending secret, records totpLastStep, and audits account.mfa_enabled.
    const code = totpCode(secret);
    const enableRes = await f.inject({
      method: "POST",
      url: "/api/v1/auth/mfa/enable",
      headers: authHeaders,
      payload: { code },
    });
    expect(enableRes.statusCode).toBe(200);
    const { recoveryCodes } = enableRes.json<{ ok: boolean; recoveryCodes: string[] }>();
    expect(recoveryCodes).toHaveLength(8);
    expect(store.users.get(userId)?.totpEnabled).toBe(true);
    expect(store.audits.map((a) => a.action)).toContain("account.mfa_enabled");

    // 3. Calling /auth/mfa/setup again with an active session MUST fail 409 without disabling MFA.
    const hijackSetup = await f.inject({
      method: "POST",
      url: "/api/v1/auth/mfa/setup",
      headers: authHeaders,
      payload: {},
    });
    expect(hijackSetup.statusCode).toBe(409);
    expect(store.users.get(userId)?.totpEnabled).toBe(true);

    // 4. Replaying the exact same TOTP step on /auth/login is rejected.
    const replayLogin = await f.inject({
      method: "POST",
      url: "/api/v1/auth/login",
      payload: { email: "drew@example.com", password: initialPw, totpCode: code },
    });
    expect(replayLogin.statusCode).toBe(401);

    // 5. Recovery code works once and is rejected on reuse.
    const rec = recoveryCodes[0]!;
    const recOk = await f.inject({
      method: "POST",
      url: "/api/v1/auth/login",
      payload: { email: "drew@example.com", password: initialPw, totpCode: rec },
    });
    expect(recOk.statusCode).toBe(200);

    const recReplay = await f.inject({
      method: "POST",
      url: "/api/v1/auth/login",
      payload: { email: "drew@example.com", password: initialPw, totpCode: rec },
    });
    expect(recReplay.statusCode).toBe(401);

    await f.close();
  });

  it("enforces per-account MFA lockout across rotating client IPs", async () => {
    const { f, initialPw, authHeaders } = await setupHarness();

    const setupRes = await f.inject({
      method: "POST",
      url: "/api/v1/auth/mfa/setup",
      headers: authHeaders,
      payload: {},
    });
    const { secret } = setupRes.json<{ secret: string }>();
    await f.inject({
      method: "POST",
      url: "/api/v1/auth/mfa/enable",
      headers: authHeaders,
      payload: { code: totpCode(secret) },
    });

    for (let i = 1; i <= 10; i++) {
      const res = await f.inject({
        method: "POST",
        url: "/api/v1/auth/login",
        headers: { "x-forwarded-for": `203.0.113.${i}` },
        payload: { email: "drew@example.com", password: initialPw, totpCode: "000000" },
      });
      expect(res.statusCode).toBe(401);
    }

    const locked = await f.inject({
      method: "POST",
      url: "/api/v1/auth/login",
      headers: { "x-forwarded-for": "203.0.113.99" },
      payload: { email: "drew@example.com", password: initialPw, totpCode: "000000" },
    });
    expect(locked.statusCode).toBe(429);

    await f.close();
  });

  it("revokes personal API tokens and other sessions on password change and reset, and logs audit events", async () => {
    const { f, store, userId, initialPw, authHeaders } = await setupHarness();
    store.sessions.set("other-session", {
      tokenHash: "other-session",
      userId,
      createdAt: new Date(),
      expiresAt: new Date(Date.now() + 86_400_000),
    });
    expect(store.tokens.size).toBe(1);

    const nextPw = "new-battery-staple-horse-99";
    const pwRes = await f.inject({
      method: "POST",
      url: "/api/v1/auth/password",
      headers: authHeaders,
      payload: { currentPassword: initialPw, newPassword: nextPw },
    });
    expect(pwRes.statusCode).toBe(200);
    expect(store.tokens.size).toBe(0);
    expect(store.sessions.has("other-session")).toBe(false);
    expect(store.audits.map((a) => a.action)).toContain("account.password_changed");

    // Seed a token + reset entry and test /auth/reset revokes everything.
    store.tokens.set("tok-2", { id: "tok-2", orgId: "22222222-2222-4222-8222-222222222222", createdBy: userId });
    const resetToken = randomToken();
    store.resets.set("r1", {
      id: "r1",
      userId,
      tokenHash: sha256(resetToken),
      createdAt: new Date(),
      expiresAt: new Date(Date.now() + 3_600_000),
      usedAt: null,
    });

    const resetRes = await f.inject({
      method: "POST",
      url: "/api/v1/auth/reset",
      payload: { token: resetToken, password: "reset-password-strong-123" },
    });
    expect(resetRes.statusCode).toBe(200);
    expect(store.tokens.size).toBe(0);
    expect(store.sessions.size).toBe(0);
    expect(store.audits.map((a) => a.action)).toContain("account.password_reset");

    await f.close();
  });
});
