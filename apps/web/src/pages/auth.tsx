import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { type ReactNode, useState } from "react";
import { Link, Navigate, useLocation, useNavigate, useParams } from "react-router";
import { api } from "../api";
import { Button, Empty, Failure, Field, Load, Notice, useTitle } from "../ui";

function Card({ title, sub, children }: { title: string; sub: ReactNode; children: ReactNode }) {
  useTitle(title);
  return (
    <main className="auth">
      <div className="auth-card">
        <img src="/logo.svg" alt="Aegis" width="44" height="49" />
        <h1>{title}</h1>
        <p className="sub">{sub}</p>
        {children}
      </div>
    </main>
  );
}

function useAuthForm(path: string) {
  const qc = useQueryClient();
  const nav = useNavigate();
  const from = (useLocation().state as { from?: string } | null)?.from ?? "/";
  const m = useMutation({
    mutationFn: (body: unknown) => api(path, { method: "POST", body }),
    onSuccess: () => {
      qc.clear();
      nav(from, { replace: true });
    },
  });
  return {
    m,
    submit: (e: React.FormEvent<HTMLFormElement>) => {
      e.preventDefault();
      m.mutate(Object.fromEntries(new FormData(e.currentTarget)));
    },
  };
}
const useStatus = () =>
  useQuery<{ needsSetup: boolean; emailConfigured: boolean }>({ queryKey: ["status"], queryFn: () => api("/status") });

export function Login() {
  const qc = useQueryClient();
  const nav = useNavigate();
  const from = (useLocation().state as { from?: string } | null)?.from ?? "/";
  const status = useStatus();
  const [mfaStep, setMfaStep] = useState(false);
  const [creds, setCreds] = useState<{ email: string; password: string } | null>(null);
  const m = useMutation({
    mutationFn: (body: { email: string; password: string; totpCode?: string }) =>
      api<{ ok: boolean; mfaRequired?: boolean }>("/auth/login", { method: "POST", body }),
    onSuccess: (res, vars) => {
      if (res.mfaRequired) {
        setCreds({ email: vars.email, password: vars.password });
        setMfaStep(true);
        return;
      }
      qc.clear();
      nav(from, { replace: true });
    },
  });
  if (status.data?.needsSetup) return <Navigate to="/setup" replace />;
  return (
    <Card
      title={mfaStep ? "Two-factor verification" : "Sign in"}
      sub={
        mfaStep
          ? "Enter the 6-digit code from your authenticator app or a recovery code."
          : "Monitor the internet-facing assets you own."
      }
    >
      <form
        className="stack"
        onSubmit={(e) => {
          e.preventDefault();
          const d = new FormData(e.currentTarget);
          if (mfaStep && creds) {
            m.mutate({ ...creds, totpCode: String(d.get("totpCode") ?? "") });
          } else {
            m.mutate({ email: String(d.get("email") ?? ""), password: String(d.get("password") ?? "") });
          }
        }}
      >
        {!mfaStep ? (
          <>
            <Field label="Email">
              {(p) => <input {...p} name="email" type="email" autoComplete="username" required />}
            </Field>
            <Field label="Password">
              {(p) => <input {...p} name="password" type="password" autoComplete="current-password" required />}
            </Field>
          </>
        ) : (
          <Field label="Authentication code">
            {(p) => <input {...p} name="totpCode" autoComplete="one-time-code" required />}
          </Field>
        )}
        <Failure of={[m]} />
        <Button type="submit" variant="primary" busy={m.isPending}>
          {mfaStep ? "Verify" : "Sign in"}
        </Button>
        {mfaStep ? (
          <Button
            type="button"
            variant="ghost"
            onClick={() => {
              setMfaStep(false);
              setCreds(null);
              m.reset();
            }}
          >
            Back to sign in
          </Button>
        ) : (
          status.data?.emailConfigured && (
            <p className="note">
              <Link to="/forgot-password">Forgot your password?</Link>
            </p>
          )
        )}
      </form>
    </Card>
  );
}

export function ForgotPassword() {
  const [sent, setSent] = useState(false);
  const m = useMutation({
    mutationFn: (email: string) => api("/auth/reset-request", { method: "POST", body: { email } }),
    onSuccess: () => setSent(true),
  });
  return (
    <Card title="Reset password" sub="We will send a single-use reset link if an account exists for that address.">
      {sent ? (
        <div className="stack">
          <Notice tone="ok">
            If that email address is registered, a reset link has been sent. It expires in 1 hour.
          </Notice>
          <Link to="/login">Back to sign in</Link>
        </div>
      ) : (
        <form
          className="stack"
          onSubmit={(e) => {
            e.preventDefault();
            m.mutate(String(new FormData(e.currentTarget).get("email") ?? ""));
          }}
        >
          <Field label="Email">
            {(p) => <input {...p} name="email" type="email" autoComplete="username" required />}
          </Field>
          <Failure of={[m]} />
          <Button type="submit" variant="primary" busy={m.isPending}>
            Send reset link
          </Button>
          <p className="note">
            <Link to="/login">Back to sign in</Link>
          </p>
        </form>
      )}
    </Card>
  );
}

export function ResetPassword() {
  const { token } = useParams();
  const [done, setDone] = useState(false);
  const m = useMutation({
    mutationFn: (password: string) => api("/auth/reset", { method: "POST", body: { token, password } }),
    onSuccess: () => setDone(true),
  });
  return (
    <Card title="Choose a new password" sub="All existing sessions will be signed out.">
      {done ? (
        <div className="stack">
          <Notice tone="ok">Your password has been updated. Sign in with your new password.</Notice>
          <Link to="/login">Go to sign in</Link>
        </div>
      ) : (
        <form
          className="stack"
          onSubmit={(e) => {
            e.preventDefault();
            m.mutate(String(new FormData(e.currentTarget).get("password") ?? ""));
          }}
        >
          <Field label="New password" hint="At least 12 characters.">
            {(p) => (
              <input {...p} name="password" type="password" autoComplete="new-password" required minLength={12} />
            )}
          </Field>
          <Failure of={[m]} />
          <Button type="submit" variant="primary" busy={m.isPending}>
            Update password
          </Button>
        </form>
      )}
    </Card>
  );
}

export function Setup() {
  const { m, submit } = useAuthForm("/auth/setup");
  const status = useStatus();
  if (status.data && !status.data.needsSetup && m.isIdle) return <Navigate to="/login" replace />;
  return (
    <Card title="Set up Aegis" sub="Create the owner account for this server. This page closes once it is done.">
      <form className="stack" onSubmit={submit}>
        <Field label="Organization">
          {(p) => <input {...p} name="organization" autoComplete="organization" required maxLength={100} />}
        </Field>
        <Field label="Your name">
          {(p) => <input {...p} name="name" autoComplete="name" required maxLength={100} />}
        </Field>
        <Field label="Email">
          {(p) => <input {...p} name="email" type="email" autoComplete="username" required />}
        </Field>
        <Field label="Password" hint="At least 12 characters.">
          {(p) => <input {...p} name="password" type="password" autoComplete="new-password" required minLength={12} />}
        </Field>
        <Failure of={[m]} />
        <Button type="submit" variant="primary" busy={m.isPending}>
          Create account
        </Button>
      </form>
    </Card>
  );
}

export function InvitePage() {
  const { token } = useParams();
  const { m, submit } = useAuthForm(`/invites/${token}`);
  const q = useQuery<{ email: string; role: string; organization: string; hasAccount: boolean; mfaEnabled?: boolean }>({
    queryKey: ["invite", token],
    queryFn: () => api(`/invites/${token}`),
    retry: false,
  });
  if (q.error && m.isIdle)
    return (
      <main className="auth">
        <Empty title="This invitation is not valid">
          <p>It may have expired or been used already. Ask for a new one.</p>
          <Link to="/login">Go to sign in</Link>
        </Empty>
      </main>
    );
  return (
    <Card
      title={q.data ? `Join ${q.data.organization}` : "Invitation"}
      sub={q.data ? `You were invited as ${q.data.role}, using ${q.data.email}.` : ""}
    >
      <Load q={q} rows={3}>
        {(d) => (
          <form className="stack" onSubmit={submit}>
            {!d.hasAccount && (
              <Field label="Your name">
                {(p) => <input {...p} name="name" autoComplete="name" required maxLength={100} />}
              </Field>
            )}
            <Field
              label={d.hasAccount ? "Your existing Aegis password" : "Password"}
              hint={d.hasAccount ? undefined : "At least 12 characters."}
            >
              {(p) => (
                <input
                  {...p}
                  name="password"
                  type="password"
                  autoComplete={d.hasAccount ? "current-password" : "new-password"}
                  minLength={d.hasAccount ? undefined : 12}
                  required
                />
              )}
            </Field>
            {d.mfaEnabled && (
              <Field label="Authenticator or recovery code">
                {(p) => <input {...p} name="totpCode" autoComplete="one-time-code" required maxLength={32} />}
              </Field>
            )}
            <Failure of={[m]} />
            <Button type="submit" variant="primary" busy={m.isPending}>
              Join organization
            </Button>
          </form>
        )}
      </Load>
    </Card>
  );
}
