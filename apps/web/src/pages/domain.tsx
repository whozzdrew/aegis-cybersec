import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router";
import { isActive, type ScanRow, useApi, useOrg, useSend } from "../api";
import { plural, words } from "../format";
import {
  Button,
  Confirm,
  CopyText,
  Empty,
  Failure,
  Field,
  Load,
  Notice,
  PageHead,
  Panel,
  Segments,
  Tag,
  Time,
  useTitle,
  useToast,
} from "../ui";

interface Detail {
  id: string;
  root: string;
  status: "pending" | "verified" | "lapsed";
  method: "dns" | "http" | null;
  subdomains: boolean;
  exclude: string[];
  maxRps: number;
  intervalHours: number;
  paused: boolean;
  lastProofAt: string | null;
  lastCheckDetail: string | null;
  nextScanAt: string | null;
  verification: { dns: { name: string; value: string }; http: { url: string; content: string } };
  scans: ScanRow[];
}

export function DomainPage() {
  const { id } = useParams();
  const q = useApi<Detail>(`/domains/${id}`, {
    refetchInterval: (x) => (x.state.data?.scans.some(isActive) ? 2500 : false),
  });
  useTitle(q.data?.root ?? "Domain");
  return (
    <Load q={q} rows={8}>
      {(d) => <Body d={d} />}
    </Load>
  );
}

function Body({ d }: { d: Detail }) {
  const { can, org } = useOrg();
  const nav = useNavigate();
  const toast = useToast();
  const [removing, setRemoving] = useState(false);
  const scan = useSend<void, { id: string }>(
    () => ({ path: "/scans", body: { domainId: d.id } }),
    (r) => nav(`/scans/${r.id}`),
  );
  const pause = useSend<boolean>(
    (paused) => ({ path: `/domains/${d.id}`, method: "PATCH", body: { paused } }),
    (_r, p) => toast(p ? "Paused. A running scan stops within seconds." : "Resumed"),
  );
  const remove = useSend<void>(
    () => ({ path: `/domains/${d.id}`, method: "DELETE" }),
    () => {
      toast(`${d.root} removed`);
      nav("/domains");
    },
  );
  const busy = d.scans.some(isActive);
  const ok = d.status === "verified";
  return (
    <>
      <PageHead
        back={{ to: "/domains", label: "Domains" }}
        title={<span className="host">{d.root}</span>}
        sub={
          !ok
            ? "Aegis will not scan this domain until you prove you control it."
            : d.subdomains
              ? "Aegis may contact this host and everything beneath it, except exclusions."
              : "Aegis may contact this host only."
        }
        actions={
          ok && (
            <>
              {can("admin") && (
                <Button busy={pause.isPending} onClick={() => pause.mutate(!d.paused)}>
                  {d.paused ? "Resume" : "Pause"}
                </Button>
              )}
              {can("analyst") && (
                <Button
                  variant="primary"
                  busy={scan.isPending}
                  disabled={busy || d.paused || org.paused}
                  onClick={() => scan.mutate()}
                >
                  {busy ? "Scan in progress" : "Scan now"}
                </Button>
              )}
            </>
          )
        }
      />
      <div className="meta">
        <Tag value={d.status} label={d.status === "pending" ? "Needs proof" : undefined} />
        {d.paused && <Tag value="paused" />}
        {ok && (
          <span>
            Ownership confirmed <Time at={d.lastProofAt} /> by {d.method === "dns" ? "DNS record" : "file"}
          </span>
        )}
        {ok && !d.paused && d.nextScanAt && (
          <span>
            Next scan <Time at={d.nextScanAt} />
          </span>
        )}
      </div>
      <Failure of={[scan, pause]} />
      {d.status === "lapsed" && (
        <Notice tone="bad">
          Scanning stopped because the proof of ownership disappeared. {d.lastCheckDetail} Publish it again, then
          verify.
        </Notice>
      )}
      <div className="stack-l">
        {(!ok || !d.subdomains) && <Verify d={d} />}
        {ok && (
          <div className="split even">
            <Scope key={`${d.exclude}|${d.maxRps}|${d.intervalHours}`} d={d} />
            <Panel title="Recent scans" flush>
              {d.scans.length === 0 ? (
                <Empty title="No scans yet">
                  <p>The first scan starts within a minute of verification.</p>
                </Empty>
              ) : (
                <ul className="list">
                  {d.scans.map((s) => (
                    <li key={s.id}>
                      <Link to={`/scans/${s.id}`}>
                        <Tag value={s.status} />
                        <span className="grow dim">{plural(s.stats.probed ?? 0, "host")}</span>
                        <Time at={s.createdAt} />
                      </Link>
                    </li>
                  ))}
                </ul>
              )}
            </Panel>
          </div>
        )}
        {can("admin") && (
          <Panel title="Remove this domain">
            <div className="row between">
              <p>Deletes its assets, findings, scans and history. The audit log keeps a record.</p>
              <Button variant="danger" onClick={() => setRemoving(true)}>
                Remove domain…
              </Button>
            </div>
          </Panel>
        )}
      </div>
      <Confirm
        open={removing}
        onClose={() => setRemoving(false)}
        title={`Remove ${d.root}?`}
        action="Remove domain"
        typed={d.root}
        busy={remove.isPending}
        error={remove.error}
        onConfirm={() => remove.mutate()}
      >
        <p>Its assets, findings, scans and change history are deleted. This cannot be undone.</p>
      </Confirm>
    </>
  );
}

function Verify({ d }: { d: Detail }) {
  const { can } = useOrg();
  const toast = useToast();
  const upgrade = d.status === "verified";
  const [method, setMethod] = useState("dns");
  const m = useSend<void, { verified: boolean; detail: string }>(
    () => ({ path: `/domains/${d.id}/verify`, body: { method } }),
    (r) => r.verified && toast("Ownership confirmed"),
  );
  const dns = method === "dns";
  const { verification: v } = d;
  const steps: [string, string, string][] = dns
    ? [
        ["Name", v.dns.name, "record name"],
        ["Value", v.dns.value, "record value"],
      ]
    : [
        ["Address", v.http.url, "file address"],
        ["Content", v.http.content, "file content"],
      ];
  return (
    <Panel title={upgrade ? "Include subdomains" : "Prove you control this domain"}>
      <div className="stack">
        {!upgrade && (
          <Segments
            label="Method"
            value={method}
            options={[
              ["dns", "DNS record"],
              ["http", "File on the site"],
            ]}
            onChange={(x) => {
              setMethod(x);
              m.reset();
            }}
          />
        )}
        <p className="prose">
          {upgrade ? (
            "A file proves control of one host. Publish this TXT record to bring subdomains into scope:"
          ) : dns ? (
            <>
              Covers <span className="host">{d.root}</span> and every subdomain. Create this TXT record with your DNS
              provider:
            </>
          ) : (
            "Covers this host only, not subdomains. Serve a text file over HTTPS with a valid certificate:"
          )}
        </p>
        {steps.map(([l, value, name]) => (
          <div key={l}>
            <p className="label">{l}</p>
            <CopyText value={value} label={name} />
          </div>
        ))}
        {m.data && !m.data.verified && (
          <Notice tone="warn">
            {m.data.detail}
            {dns && " DNS changes can take a few minutes to appear."}
          </Notice>
        )}
        <Failure of={[m]} />
        {can("admin") ? (
          <div className="row">
            <Button variant="primary" busy={m.isPending} onClick={() => m.mutate()}>
              Verify
            </Button>
            <span className="note">Keep it published. Aegis checks it before every scan.</span>
          </div>
        ) : (
          <Notice>Only an administrator can verify a domain.</Notice>
        )}
      </div>
    </Panel>
  );
}

function Scope({ d }: { d: Detail }) {
  const { can } = useOrg();
  const toast = useToast();
  const m = useSend<object>(
    (body) => ({ path: `/domains/${d.id}`, method: "PATCH", body }),
    () => toast("Scope saved"),
  );
  const ro = !can("admin");
  const every = [...new Set([6, 12, 24, 72, 168, d.intervalHours])].sort((a, b) => a - b);
  return (
    <Panel title="Scope and pace">
      <form
        className="stack"
        onSubmit={(e) => {
          e.preventDefault();
          const f = new FormData(e.currentTarget);
          m.mutate({
            exclude: words(f.get("exclude")),
            maxRps: Number(f.get("maxRps")),
            intervalHours: Number(f.get("intervalHours")),
          });
        }}
      >
        {d.subdomains && (
          <Field label="Never contact" hint="One host per line. Everything beneath it is excluded too.">
            {(p) => (
              <textarea
                {...p}
                name="exclude"
                className="mono"
                rows={4}
                defaultValue={d.exclude.join("\n")}
                disabled={ro}
                spellCheck={false}
                autoCapitalize="none"
                placeholder={`payments.${d.root}`}
              />
            )}
          </Field>
        )}
        <div className="cols">
          <Field label="Requests per second">
            {(p) => (
              <input
                {...p}
                name="maxRps"
                type="number"
                min={0.5}
                max={10}
                step={0.5}
                defaultValue={d.maxRps}
                disabled={ro}
                required
              />
            )}
          </Field>
          <Field label="Scan every">
            {(p) => (
              <select {...p} name="intervalHours" defaultValue={d.intervalHours} disabled={ro}>
                {every.map((h) => (
                  <option key={h} value={h}>
                    {h % 24 || h === 24 ? plural(h, "hour") : plural(h / 24, "day")}
                  </option>
                ))}
              </select>
            )}
          </Field>
        </div>
        <Failure of={[m]} />
        {!ro && (
          <Button type="submit" busy={m.isPending}>
            Save scope
          </Button>
        )}
      </form>
    </Panel>
  );
}
