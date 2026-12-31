import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { NavLink, useParams } from "react-router";
import { api, LEVELS, type Role, type Severity, useApi, useOrg, useSend } from "../api";
import { cap, date, dateTime, plural, words } from "../format";
import {
  Button,
  Confirm,
  CopyText,
  Dialog,
  Empty,
  Failure,
  Field,
  Load,
  Notice,
  PageHead,
  Panel,
  Tag,
  Time,
  useTitle,
  useToast,
} from "../ui";

const TABS: Record<string, { label: string; admin: boolean; page: () => React.ReactNode }> = {
  "": { label: "Organization", admin: false, page: Organization },
  security: { label: "Security", admin: false, page: Security },
  members: { label: "Members", admin: false, page: Members },
  notifications: { label: "Notifications", admin: true, page: Channels },
  tokens: { label: "API tokens", admin: true, page: Tokens },
  audit: { label: "Audit log", admin: true, page: Audit },
};

export function SettingsPage() {
  useTitle("Settings");
  const { tab = "" } = useParams();
  const admin = useOrg().can("admin");
  const t = TABS[tab];
  return (
    <>
      <PageHead title="Settings" />
      <nav className="tabs" aria-label="Settings">
        {Object.entries(TABS)
          .filter(([, x]) => admin || !x.admin)
          .map(([k, x]) => (
            <NavLink key={k} end to={`/settings${k && `/${k}`}`}>
              {x.label}
            </NavLink>
          ))}
      </nav>
      {!t ? (
        <Empty title="Page not found" />
      ) : t.admin && !admin ? (
        <Empty title="Only administrators can see this" />
      ) : (
        <t.page />
      )}
    </>
  );
}

function Organization() {
  const { org, can, switchTo } = useOrg();
  const qc = useQueryClient();
  const toast = useToast();
  const [creating, setCreating] = useState(false);
  const refresh = () => qc.invalidateQueries({ queryKey: ["me"] });
  const m = useSend<object>(
    (body) => ({ path: "", method: "PATCH", body }),
    () => {
      void refresh();
      toast("Saved");
    },
  );
  const create = useMutation({
    mutationFn: (name: string) => api<{ id: string }>("/orgs", { method: "POST", body: { name } }),
    onSuccess: async (o) => {
      await refresh();
      setCreating(false);
      switchTo(o.id);
    },
  });
  return (
    <div className="stack-l narrow">
      <Panel title="Name">
        <form
          className="inline-form"
          key={org.id}
          onSubmit={(e) => {
            e.preventDefault();
            m.mutate({ name: new FormData(e.currentTarget).get("name") });
          }}
        >
          <Field label="Organization name">
            {(p) => (
              <input {...p} name="name" defaultValue={org.name} required maxLength={100} disabled={!can("admin")} />
            )}
          </Field>
          {can("admin") && (
            <Button type="submit" busy={m.isPending}>
              Save
            </Button>
          )}
        </form>
      </Panel>
      <Panel title="Scanning">
        <div className="row between">
          <p>
            {org.paused
              ? "All scanning is paused. No scan request leaves Aegis for any domain."
              : "Pausing stops every scan in this organization within seconds."}
          </p>
          {can("admin") && (
            <Button
              variant={org.paused ? "primary" : "danger"}
              busy={m.isPending}
              onClick={() => m.mutate({ paused: !org.paused })}
            >
              {org.paused ? "Resume scanning" : "Pause all scanning"}
            </Button>
          )}
        </div>
      </Panel>
      <Failure of={[m]} />
      <Panel title="Another organization">
        <div className="row between">
          <p>Organizations share nothing: domains, findings and members are separate.</p>
          <Button onClick={() => setCreating(true)}>Create organization</Button>
        </div>
      </Panel>
      <Dialog
        open={creating}
        onClose={() => {
          create.reset();
          setCreating(false);
        }}
        title="Create an organization"
      >
        <form
          className="stack"
          onSubmit={(e) => {
            e.preventDefault();
            create.mutate(String(new FormData(e.currentTarget).get("name")));
          }}
        >
          <Field label="Name" error={create.error?.message}>
            {(p) => <input {...p} name="name" required maxLength={100} />}
          </Field>
          <div className="row end">
            <Button onClick={() => setCreating(false)}>Cancel</Button>
            <Button type="submit" variant="primary" busy={create.isPending}>
              Create
            </Button>
          </div>
        </form>
      </Dialog>
    </div>
  );
}

const ROLES: [Role, string][] = [
  ["viewer", "Reads everything except settings"],
  ["analyst", "Also runs scans and triages findings"],
  ["admin", "Also manages domains, members and notifications"],
  ["owner", "Also manages owners"],
];
type Target = { id: string; name: string } | null;

function Members() {
  const { can, me, org } = useOrg();
  const toast = useToast();
  const q = useApi<{
    members: { id: string; email: string; name: string; role: Role }[];
    invites: { id: string; email: string; role: Role; expiresAt: string }[];
  }>("/members");
  const [link, setLink] = useState<string | null>(null);
  const [removing, setRemoving] = useState<Target>(null);
  const invite = useSend<object, { url: string }>(
    (body) => ({ path: "/invites", body }),
    (r) => setLink(r.url),
  );
  const role = useSend<{ id: string; role: string }>(
    (v) => ({ path: `/members/${v.id}`, method: "PATCH", body: { role: v.role } }),
    () => toast("Role changed"),
  );
  const remove = useSend<string>(
    (id) => ({ path: `/members/${id}`, method: "DELETE" }),
    () => {
      toast("Member removed");
      setRemoving(null);
    },
  );
  const withdraw = useSend<string>(
    (id) => ({ path: `/invites/${id}`, method: "DELETE" }),
    () => toast("Invitation withdrawn"),
  );
  const roles = ROLES.filter(([r]) => r !== "owner" || org.role === "owner").map(([r]) => (
    <option key={r} value={r}>
      {cap(r)}
    </option>
  ));
  const manage = (r: Role) => can("admin") && (r !== "owner" || org.role === "owner");
  return (
    <div className="stack-l narrow">
      {can("admin") && (
        <Panel title="Invite someone">
          <form
            className="inline-form"
            onSubmit={(e) => {
              e.preventDefault();
              const f = e.currentTarget;
              const d = new FormData(f);
              invite.mutate({ email: d.get("email"), role: d.get("role") }, { onSuccess: () => f.reset() });
            }}
          >
            <Field label="Email">{(p) => <input {...p} name="email" type="email" required autoComplete="off" />}</Field>
            <Field label="Role">
              {(p) => (
                <select {...p} name="role" defaultValue="analyst">
                  {roles}
                </select>
              )}
            </Field>
            <Button type="submit" variant="primary" busy={invite.isPending}>
              Create invitation
            </Button>
          </form>
          <Failure of={[invite]} />
          {link && (
            <div className="stack reveal">
              <p>Send this link yourself. It works once, for 7 days, and is not shown again.</p>
              <CopyText value={link} label="invitation link" />
            </div>
          )}
          <dl className="kv roles">
            {ROLES.map(([r, t]) => (
              <div key={r}>
                <dt>{cap(r)}</dt>
                <dd>{t}</dd>
              </div>
            ))}
          </dl>
        </Panel>
      )}
      <Failure of={[role, withdraw]} />
      <Panel title="Members" flush>
        <Load q={q} rows={3}>
          {(d) => (
            <ul className="list">
              {d.members.map((m) => (
                <li key={m.id}>
                  <div className="wrap">
                    <span className="grow">
                      <b>
                        {m.name}
                        {m.id === me.user.id && " (you)"}
                      </b>
                      <small>{m.email}</small>
                    </span>
                    {manage(m.role) ? (
                      <>
                        <select
                          aria-label={`Role of ${m.name}`}
                          value={m.role}
                          disabled={role.isPending}
                          onChange={(e) => role.mutate({ id: m.id, role: e.target.value })}
                        >
                          {roles}
                        </select>
                        <Button variant="ghost" onClick={() => setRemoving(m)} aria-label={`Remove ${m.name}`}>
                          Remove
                        </Button>
                      </>
                    ) : (
                      <span>{cap(m.role)}</span>
                    )}
                  </div>
                </li>
              ))}
              {d.invites.map((i) => (
                <li key={i.id}>
                  <div className="wrap">
                    <span className="grow">
                      <b>{i.email}</b>
                      <small>
                        Invited as {i.role}, link expires <Time at={i.expiresAt} />
                      </small>
                    </span>
                    {can("admin") && (
                      <Button
                        variant="ghost"
                        onClick={() => withdraw.mutate(i.id)}
                        aria-label={`Withdraw invitation for ${i.email}`}
                      >
                        Withdraw
                      </Button>
                    )}
                  </div>
                </li>
              ))}
            </ul>
          )}
        </Load>
      </Panel>
      <Confirm
        open={!!removing}
        onClose={() => setRemoving(null)}
        title={`Remove ${removing?.name}?`}
        action="Remove member"
        busy={remove.isPending}
        error={remove.error}
        onConfirm={() => removing && remove.mutate(removing.id)}
      >
        <p>They lose access to {org.name} immediately, and the API tokens they created are revoked.</p>
      </Confirm>
    </div>
  );
}

interface ChannelData {
  channels: { id: string; name: string; kind: string; hint: string; minSeverity: Severity; enabled: boolean }[];
  deliveries: {
    id: string;
    subject: string;
    status: string;
    error: string | null;
    createdAt: string;
    channel: string;
  }[];
}
const HINTS: Record<string, string> = {
  webhook: "Each request carries an HMAC signature you can verify.",
  slack: "An incoming webhook URL from Slack.",
  email: "Separate with commas.",
};

function Channels() {
  const toast = useToast();
  const q = useApi<ChannelData>("/channels", {
    refetchInterval: (x) => (x.state.data?.deliveries.some((d) => d.status === "pending") ? 2000 : false),
  });
  const email = useQuery<{ emailConfigured: boolean }>({ queryKey: ["status"], queryFn: () => api("/status") }).data
    ?.emailConfigured;
  const [kind, setKind] = useState("webhook");
  const [secret, setSecret] = useState<string | null>(null);
  const [removing, setRemoving] = useState<Target>(null);
  const add = useSend<object, { secret: string | null }>(
    (body) => ({ path: "/channels", body }),
    (r) => {
      setSecret(r.secret);
      toast("Channel added");
    },
  );
  const patch = useSend<{ id: string; body: object }>(
    (v) => ({ path: `/channels/${v.id}`, method: "PATCH", body: v.body }),
    () => toast("Saved"),
  );
  const test = useSend<string>(
    (id) => ({ path: `/channels/${id}/test` }),
    () => toast("Test queued. The result appears under recent deliveries."),
  );
  const remove = useSend<string>(
    (id) => ({ path: `/channels/${id}`, method: "DELETE" }),
    () => {
      toast("Channel removed");
      setRemoving(null);
    },
  );
  const submit = (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const f = e.currentTarget;
    const d = new FormData(f);
    add.mutate(
      {
        kind,
        name: d.get("name"),
        minSeverity: d.get("min"),
        ...(kind === "email" ? { to: words(d.get("to")) } : { url: d.get("to") }),
      },
      { onSuccess: () => f.reset() },
    );
  };
  return (
    <div className="stack-l narrow">
      <Panel title="Add a channel">
        <form className="stack" onSubmit={submit}>
          <div className="cols">
            <Field label="Type">
              {(p) => (
                <select {...p} value={kind} onChange={(e) => setKind(e.target.value)}>
                  <option value="webhook">Webhook</option>
                  <option value="slack">Slack</option>
                  <option value="email" disabled={!email}>
                    Email{email === false ? " (not set up)" : ""}
                  </option>
                </select>
              )}
            </Field>
            <Field label="Name">{(p) => <input {...p} name="name" required maxLength={100} />}</Field>
            <Field label="Send from severity">
              {(p) => (
                <select {...p} name="min" defaultValue="medium">
                  {LEVELS.map((l) => (
                    <option key={l} value={l}>
                      {cap(l)}
                    </option>
                  ))}
                </select>
              )}
            </Field>
          </div>
          <Field label={kind === "email" ? "Addresses" : "URL"} hint={HINTS[kind]}>
            {(p) => <input {...p} name="to" type={kind === "email" ? "text" : "url"} required autoComplete="off" />}
          </Field>
          <Failure of={[add]} />
          <Button type="submit" variant="primary" busy={add.isPending}>
            Add channel
          </Button>
          <p className="note">
            One message per scan, and only when something is new, reopened, worse or importantly changed.
          </p>
        </form>
        {secret && (
          <div className="stack reveal">
            <p>Use this secret to check the signature. It is not shown again.</p>
            <CopyText value={secret} label="signing secret" />
          </div>
        )}
      </Panel>
      <Failure of={[patch, test]} />
      <Load q={q} rows={4}>
        {(d) => (
          <>
            <Panel title="Channels" flush>
              {d.channels.length === 0 ? (
                <Empty title="No channels" />
              ) : (
                <ul className="list">
                  {d.channels.map((c) => (
                    <li key={c.id}>
                      <div className="wrap">
                        <span className="grow">
                          <b>{c.name}</b>
                          <small>
                            {cap(c.kind)} to {c.hint}
                          </small>
                        </span>
                        <select
                          aria-label={`Minimum severity for ${c.name}`}
                          value={c.minSeverity}
                          onChange={(e) => patch.mutate({ id: c.id, body: { minSeverity: e.target.value } })}
                        >
                          {LEVELS.map((l) => (
                            <option key={l} value={l}>
                              From {l}
                            </option>
                          ))}
                        </select>
                        <label className="check-label">
                          <input
                            type="checkbox"
                            checked={c.enabled}
                            onChange={(e) => patch.mutate({ id: c.id, body: { enabled: e.target.checked } })}
                          />
                          On
                        </label>
                        <Button
                          onClick={() => test.mutate(c.id)}
                          busy={test.isPending && test.variables === c.id}
                          aria-label={`Send a test to ${c.name}`}
                        >
                          Test
                        </Button>
                        <Button variant="ghost" onClick={() => setRemoving(c)} aria-label={`Remove ${c.name}`}>
                          Remove
                        </Button>
                      </div>
                    </li>
                  ))}
                </ul>
              )}
            </Panel>
            {d.deliveries.length > 0 && (
              <Panel title="Recent deliveries" flush>
                <ul className="list">
                  {d.deliveries.map((x) => (
                    <li key={x.id}>
                      <div>
                        <Tag value={x.status === "pending" ? "queued" : x.status} label={cap(x.status)} />
                        <span className="grow">
                          <b>{x.subject}</b>
                          <small>
                            {x.channel}
                            {x.error && `. ${x.error}`}
                          </small>
                        </span>
                        <Time at={x.createdAt} />
                      </div>
                    </li>
                  ))}
                </ul>
              </Panel>
            )}
          </>
        )}
      </Load>
      <Confirm
        open={!!removing}
        onClose={() => setRemoving(null)}
        title={`Remove ${removing?.name}?`}
        action="Remove channel"
        busy={remove.isPending}
        error={remove.error}
        onConfirm={() => removing && remove.mutate(removing.id)}
      >
        <p>Its delivery history is removed too.</p>
      </Confirm>
    </div>
  );
}

function Tokens() {
  const toast = useToast();
  const q =
    useApi<
      { id: string; name: string; prefix: string; role: string; expiresAt: string | null; lastUsedAt: string | null }[]
    >("/tokens");
  const [token, setToken] = useState<string | null>(null);
  const [removing, setRemoving] = useState<Target>(null);
  const add = useSend<object, { token: string }>(
    (body) => ({ path: "/tokens", body }),
    (r) => setToken(r.token),
  );
  const revoke = useSend<string>(
    (id) => ({ path: `/tokens/${id}`, method: "DELETE" }),
    () => {
      toast("Token revoked");
      setRemoving(null);
    },
  );
  return (
    <div className="stack-l narrow">
      <Panel
        title="Create a token"
        aside={
          <a href="/api/openapi.json" target="_blank" rel="noreferrer">
            API schema
          </a>
        }
      >
        <form
          className="inline-form"
          onSubmit={(e) => {
            e.preventDefault();
            const f = e.currentTarget;
            const d = new FormData(f);
            add.mutate(
              { name: d.get("name"), role: d.get("role"), expiresInDays: Number(d.get("days")) || null },
              { onSuccess: () => f.reset() },
            );
          }}
        >
          <Field label="Name">
            {(p) => <input {...p} name="name" required maxLength={100} placeholder="CI pipeline" />}
          </Field>
          <Field label="Role">
            {(p) => (
              <select {...p} name="role">
                {["viewer", "analyst", "admin"].map((r) => (
                  <option key={r} value={r}>
                    {cap(r)}
                  </option>
                ))}
              </select>
            )}
          </Field>
          <Field label="Expires">
            {(p) => (
              <select {...p} name="days" defaultValue="90">
                <option value="30">In 30 days</option>
                <option value="90">In 90 days</option>
                <option value="365">In 1 year</option>
                <option value="0">Never</option>
              </select>
            )}
          </Field>
          <Button type="submit" variant="primary" busy={add.isPending}>
            Create token
          </Button>
        </form>
        <Failure of={[add]} />
        {token && (
          <div className="stack reveal">
            <p>Copy this token now. It is not shown again.</p>
            <CopyText value={token} label="API token" />
          </div>
        )}
      </Panel>
      <Panel title="Tokens" flush>
        <Load q={q} rows={3}>
          {(d) =>
            d.length === 0 ? (
              <Empty title="No tokens" />
            ) : (
              <ul className="list">
                {d.map((t) => (
                  <li key={t.id}>
                    <div>
                      <span className="grow">
                        <b>{t.name}</b>
                        <small>
                          <span className="mono">{t.prefix}…</span> {cap(t.role)}.{" "}
                          {!t.expiresAt
                            ? "Never expires"
                            : Date.parse(t.expiresAt) < Date.now()
                              ? "Expired"
                              : `Expires ${date(t.expiresAt)}`}
                          . Last used: <Time at={t.lastUsedAt} />
                        </small>
                      </span>
                      <Button variant="ghost" onClick={() => setRemoving(t)} aria-label={`Revoke ${t.name}`}>
                        Revoke
                      </Button>
                    </div>
                  </li>
                ))}
              </ul>
            )
          }
        </Load>
      </Panel>
      <Confirm
        open={!!removing}
        onClose={() => setRemoving(null)}
        title={`Revoke ${removing?.name}?`}
        action="Revoke token"
        busy={revoke.isPending}
        error={revoke.error}
        onConfirm={() => removing && revoke.mutate(removing.id)}
      >
        <p>Anything using it stops working immediately.</p>
      </Confirm>
    </div>
  );
}

interface Entry {
  seq: number;
  at: string;
  actor: string;
  action: string;
  target: string;
  detail: Record<string, unknown>;
  ip: string | null;
}
function Audit() {
  const { org } = useOrg();
  const [before, setBefore] = useState<number[]>([]);
  const cur = before.at(-1);
  const q = useApi<{ total: number; items: Entry[] }>(`/audit?limit=50${cur ? `&before=${cur}` : ""}`, { keep: true });
  const v = useMutation({
    mutationFn: () =>
      api<{ ok: true; entries: number; head: string } | { ok: false; brokenAt: number }>(
        `/orgs/${org.id}/audit/verify`,
      ),
  });
  return (
    <div className="stack-l">
      <Panel title="Integrity">
        <div className="stack">
          <div className="row between">
            <p>
              Each entry is sealed with the one before it, using a key kept outside the database. An edited or deleted
              entry breaks the chain.
            </p>
            <Button busy={v.isPending} onClick={() => v.mutate()}>
              Verify chain
            </Button>
          </div>
          <Failure of={[v]} />
          {v.data?.ok === false && (
            <Notice tone="bad">
              The chain is broken at entry {v.data.brokenAt}. The log was changed outside Aegis.
            </Notice>
          )}
          {v.data?.ok && (
            <>
              <Notice tone="ok">
                {plural(v.data.entries, "entry", "entries")} verified. Keep this hash somewhere else: it lets you notice
                later if the newest entries were removed.
              </Notice>
              <CopyText value={v.data.head} label="head hash" />
            </>
          )}
        </div>
      </Panel>
      <Panel flush>
        <Load q={q} rows={8}>
          {(d) => (
            <>
              <table className="tbl">
                <thead>
                  <tr>
                    <th scope="col" className="num">
                      No.
                    </th>
                    <th scope="col">Action</th>
                    <th scope="col">Actor</th>
                    <th scope="col" className="hide-m">
                      Detail
                    </th>
                    <th scope="col" className="hide-s">
                      Time
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {d.items.map((e) => (
                    <tr key={e.seq}>
                      <td className="num dim">{e.seq}</td>
                      <td>
                        <b>{e.action}</b>
                        <span className="host">{e.target}</span>
                      </td>
                      <td className="actor">
                        {e.actor}
                        {e.ip && <small className="dim block">{e.ip}</small>}
                      </td>
                      <td className="hide-m mono small wrap-any">
                        {Object.keys(e.detail).length ? JSON.stringify(e.detail) : <span className="dim">None</span>}
                      </td>
                      <td className="hide-s nowrap">{dateTime(e.at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              <nav className="pager" aria-label="Audit pages">
                <span>{plural(d.total, "entry", "entries")}</span>
                <Button disabled={!before.length} onClick={() => setBefore(before.slice(0, -1))}>
                  Newer
                </Button>
                <Button
                  disabled={(d.items.at(-1)?.seq ?? 1) <= 1}
                  onClick={() => setBefore([...before, d.items.at(-1)!.seq])}
                >
                  Older
                </Button>
              </nav>
            </>
          )}
        </Load>
      </Panel>
    </div>
  );
}

function Security() {
  const { me } = useOrg();
  const qc = useQueryClient();
  const toast = useToast();
  const [setupData, setSetupData] = useState<{ secret: string; otpauthUrl: string } | null>(null);
  const [recovery, setRecovery] = useState<string[] | null>(null);

  const sessions = useQuery<{ id: string; current: boolean; createdAt: string; expiresAt: string }[]>({
    queryKey: ["sessions"],
    queryFn: () => api("/auth/sessions"),
  });

  const startMfa = useMutation({
    mutationFn: () => api<{ secret: string; otpauthUrl: string }>("/auth/mfa/setup", { method: "POST", body: {} }),
    onSuccess: (d) => {
      setSetupData(d);
      setRecovery(null);
    },
  });

  const enableMfa = useMutation({
    mutationFn: (code: string) =>
      api<{ ok: boolean; recoveryCodes: string[] }>("/auth/mfa/enable", { method: "POST", body: { code } }),
    onSuccess: (d) => {
      setSetupData(null);
      setRecovery(d.recoveryCodes);
      void qc.invalidateQueries({ queryKey: ["me"] });
      toast("Two-factor authentication enabled");
    },
  });

  const disableMfa = useMutation({
    mutationFn: (body: { password: string; code: string }) => api("/auth/mfa/disable", { method: "POST", body }),
    onSuccess: () => {
      setRecovery(null);
      void qc.invalidateQueries({ queryKey: ["me"] });
      toast("Two-factor authentication disabled");
    },
  });

  const changePassword = useMutation({
    mutationFn: (body: { currentPassword: string; newPassword: string }) =>
      api("/auth/password", { method: "POST", body }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["sessions"] });
      toast("Password updated and other sessions signed out");
    },
  });

  const revokeOthers = useMutation({
    mutationFn: () => api<{ revoked: number }>("/auth/sessions", { method: "DELETE" }),
    onSuccess: (r) => {
      void qc.invalidateQueries({ queryKey: ["sessions"] });
      toast(r.revoked ? `Signed out ${plural(r.revoked, "other session")}` : "No other active sessions");
    },
  });

  return (
    <div className="stack-l narrow">
      <Panel title="Two-factor authentication (TOTP)">
        {me.user.mfaEnabled ? (
          <div className="stack">
            <Notice tone="ok">Two-factor authentication is enabled on your account.</Notice>
            {recovery && (
              <div className="stack reveal">
                <p>Save these single-use recovery codes somewhere safe. They are not shown again.</p>
                <CopyText value={recovery.join("\n")} label="recovery codes" />
              </div>
            )}
            <form
              className="stack"
              onSubmit={(e) => {
                e.preventDefault();
                const f = e.currentTarget;
                const d = new FormData(f);
                disableMfa.mutate(
                  { password: String(d.get("password") ?? ""), code: String(d.get("code") ?? "") },
                  { onSuccess: () => f.reset() },
                );
              }}
            >
              <div className="cols">
                <Field label="Current password">
                  {(p) => <input {...p} name="password" type="password" autoComplete="current-password" required />}
                </Field>
                <Field label="Authenticator or recovery code">
                  {(p) => <input {...p} name="code" autoComplete="one-time-code" required />}
                </Field>
              </div>
              <Failure of={[disableMfa]} />
              <div>
                <Button type="submit" variant="danger" busy={disableMfa.isPending}>
                  Disable two-factor authentication
                </Button>
              </div>
            </form>
          </div>
        ) : (
          <div className="stack">
            <p>
              Protect your account with a 6-digit code from an authenticator app (1Password, Authy, Google
              Authenticator, etc.).
            </p>
            {!setupData ? (
              <div>
                <Button variant="primary" busy={startMfa.isPending} onClick={() => startMfa.mutate()}>
                  Set up authenticator app
                </Button>
              </div>
            ) : (
              <div className="stack reveal">
                <p>Add this setup key or URI to your authenticator app, then enter the 6-digit code below.</p>
                <CopyText value={setupData.secret} label="TOTP secret" />
                <CopyText value={setupData.otpauthUrl} label="otpauth URI" />
                <form
                  className="inline-form"
                  onSubmit={(e) => {
                    e.preventDefault();
                    enableMfa.mutate(String(new FormData(e.currentTarget).get("code") ?? ""));
                  }}
                >
                  <Field label="6-digit code">
                    {(p) => <input {...p} name="code" autoComplete="one-time-code" required maxLength={16} />}
                  </Field>
                  <Button type="submit" variant="primary" busy={enableMfa.isPending}>
                    Verify and enable
                  </Button>
                </form>
              </div>
            )}
            <Failure of={[startMfa, enableMfa]} />
          </div>
        )}
      </Panel>

      <Panel title="Change password">
        <form
          className="stack"
          onSubmit={(e) => {
            e.preventDefault();
            const f = e.currentTarget;
            const d = new FormData(f);
            changePassword.mutate(
              {
                currentPassword: String(d.get("currentPassword") ?? ""),
                newPassword: String(d.get("newPassword") ?? ""),
              },
              { onSuccess: () => f.reset() },
            );
          }}
        >
          <Field label="Current password">
            {(p) => <input {...p} name="currentPassword" type="password" autoComplete="current-password" required />}
          </Field>
          <Field
            label="New password"
            hint="At least 12 characters. Other browser sessions and API tokens you created will be revoked."
          >
            {(p) => (
              <input {...p} name="newPassword" type="password" autoComplete="new-password" minLength={12} required />
            )}
          </Field>
          <Failure of={[changePassword]} />
          <div>
            <Button type="submit" busy={changePassword.isPending}>
              Update password
            </Button>
          </div>
        </form>
      </Panel>

      <Panel
        title="Active sessions"
        aside={
          <Button variant="ghost" busy={revokeOthers.isPending} onClick={() => revokeOthers.mutate()}>
            Sign out other sessions
          </Button>
        }
        flush
      >
        <Load q={sessions} rows={2}>
          {(list) =>
            list.length === 0 ? (
              <Empty title="No active sessions" />
            ) : (
              <ul className="list">
                {list.map((s) => (
                  <li key={s.id}>
                    <div className="wrap">
                      <span className="grow">
                        <b>{s.current ? "Current session" : "Browser session"}</b>
                        <small>
                          Signed in <Time at={s.createdAt} /> · Expires {date(s.expiresAt)}
                        </small>
                      </span>
                      {s.current && <Tag value="active" label="Current" />}
                    </div>
                  </li>
                ))}
              </ul>
            )
          }
        </Load>
      </Panel>
    </div>
  );
}
