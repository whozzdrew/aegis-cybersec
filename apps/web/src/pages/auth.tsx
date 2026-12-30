import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import type { ReactNode } from "react";
import { Link, Navigate, useLocation, useNavigate, useParams } from "react-router";
import { api } from "../api";
import { Button, Empty, Failure, Field, Load, useTitle } from "../ui";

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
const useStatus = () => useQuery<{ needsSetup: boolean }>({ queryKey: ["status"], queryFn: () => api("/status") });

export function Login() {
  const { m, submit } = useAuthForm("/auth/login");
  if (useStatus().data?.needsSetup) return <Navigate to="/setup" replace />;
  return (
    <Card title="Sign in" sub="Monitor the internet-facing assets you own.">
      <form className="stack" onSubmit={submit}>
        <Field label="Email">
          {(p) => <input {...p} name="email" type="email" autoComplete="username" required />}
        </Field>
        <Field label="Password">
          {(p) => <input {...p} name="password" type="password" autoComplete="current-password" required />}
        </Field>
        <Failure of={[m]} />
        <Button type="submit" variant="primary" busy={m.isPending}>
          Sign in
        </Button>
      </form>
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
  const q = useQuery<{ email: string; role: string; organization: string; hasAccount: boolean }>({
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
