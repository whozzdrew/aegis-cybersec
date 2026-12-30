import { useState } from "react";
import { Link, useParams } from "react-router";
import { type Criticality, type FindingRow, useApi, useOrg, useSend } from "../api";
import { cap, date, dateTime } from "../format";
import {
  Button,
  CopyText,
  CriticalityLabel,
  Dialog,
  Failure,
  Field,
  Host,
  Load,
  Notice,
  PageHead,
  Panel,
  SeverityTag,
  Tag,
  Time,
  useTitle,
  useToast,
} from "../ui";

interface Detail extends FindingRow {
  criticality: Criticality;
  riskSteps: { label: string; delta: number }[];
  evidence: { label: string; value: string }[];
  lastSeenAt: string;
  resolution: string | null;
  lastScanId: string | null;
  rule?: { rationale: string; fix: string; references: { label: string; url: string }[]; reproduce: string };
  events: { id: number; kind: string; actor: string; note: string; scanId: string | null; at: string }[];
}

export function FindingPage() {
  const { id } = useParams();
  const q = useApi<Detail>(`/findings/${id}`);
  useTitle(q.data?.title ?? "Finding");
  return (
    <Load q={q} rows={10}>
      {(f) => <Body f={f} />}
    </Load>
  );
}

const DONE: Record<string, string> = { acknowledged: "Acknowledged", accepted: "Risk accepted", open: "Reopened" };

function Body({ f }: { f: Detail }) {
  const { can } = useOrg();
  const toast = useToast();
  const [accepting, setAccepting] = useState(false);
  const [note, setNote] = useState("");
  const send = useSend<{ status?: string; note?: string; acceptedUntil?: string }>(
    (body) => ({ path: `/findings/${f.id}`, method: "PATCH", body }),
    (_r, v) => {
      toast(DONE[v.status ?? ""] ?? "Note added");
      setAccepting(false);
      setNote("");
    },
  );
  const live = f.status !== "resolved";
  const busy = (s?: string) => send.isPending && send.variables.status === s;
  return (
    <>
      <PageHead
        back={{ to: "/findings", label: "Findings" }}
        title={f.title}
        sub={
          <Link to={`/assets/${f.assetId}`}>
            <Host>{f.hostname}</Host>
          </Link>
        }
        actions={
          live &&
          can("analyst") && (
            <>
              {f.status === "open" ? (
                <Button busy={busy("acknowledged")} onClick={() => send.mutate({ status: "acknowledged" })}>
                  Acknowledge
                </Button>
              ) : (
                <Button busy={busy("open")} onClick={() => send.mutate({ status: "open" })}>
                  Reopen
                </Button>
              )}
              {f.status !== "accepted" && (
                <Button
                  onClick={() => {
                    send.reset();
                    setAccepting(true);
                  }}
                >
                  Accept risk…
                </Button>
              )}
            </>
          )
        }
      />
      <div className="meta">
        <SeverityTag level={f.severity} />
        <Tag value={f.status} />
        <span>
          Open since <time dateTime={f.openedAt}>{date(f.openedAt)}</time>
        </span>
        <span>
          Last seen <Time at={f.lastSeenAt} />
        </span>
        {f.status === "accepted" && f.acceptedUntil && <span>Accepted until {date(f.acceptedUntil)}</span>}
      </div>
      {!accepting && <Failure of={[send]} />}
      {f.unverifiedReason && live && (
        <Notice tone="warn">
          The last scan could not re-check this. {f.unverifiedReason} The finding stays as it was.
        </Notice>
      )}
      {!live && (
        <Notice tone="ok">
          Resolved <Time at={f.resolvedAt} />. {f.resolution}
        </Notice>
      )}
      <div className="split">
        <div className="stack-l">
          <Panel title="Evidence" aside={f.lastScanId && <Link to={`/scans/${f.lastScanId}`}>Source scan</Link>}>
            <dl className="kv">
              {f.evidence.map((e) => (
                <div key={e.label}>
                  <dt>{e.label}</dt>
                  <dd className="mono">{e.value}</dd>
                </div>
              ))}
            </dl>
          </Panel>
          {f.rule && (
            <>
              <Panel title="Check it yourself">
                <CopyText value={f.rule.reproduce} label="command" />
              </Panel>
              <Panel title="How to fix it">
                <p className="prose">{f.rule.fix}</p>
              </Panel>
              <Panel title="Why it matters">
                <p className="prose">{f.rule.rationale}</p>
                <ul className="refs">
                  {f.rule.references.map((r) => (
                    <li key={r.url}>
                      <a href={r.url} target="_blank" rel="noreferrer">
                        {r.label}
                      </a>
                    </li>
                  ))}
                </ul>
              </Panel>
            </>
          )}
        </div>
        <div className="stack-l">
          <Panel title="Priority">
            <table className="sum">
              <tbody>
                {f.riskSteps.map((s) => (
                  <tr key={s.label}>
                    <th scope="row">{s.label}</th>
                    <td>
                      {s.delta > 0 ? "+" : "−"}
                      {Math.abs(s.delta)}
                    </td>
                  </tr>
                ))}
              </tbody>
              <tfoot>
                <tr>
                  <th scope="row">Priority</th>
                  <td>{f.risk}</td>
                </tr>
              </tfoot>
            </table>
            <p className="note">
              Asset criticality: <CriticalityLabel value={f.criticality} />.{" "}
              <Link to={`/assets/${f.assetId}`}>Change it</Link>
            </p>
          </Panel>
          <Panel title="History">
            <ol className="events">
              {f.events.map((e) => (
                <li key={e.id}>
                  <div>
                    <b>{cap(e.kind)}</b> by{" "}
                    {e.actor !== "system" ? (
                      e.actor
                    ) : e.scanId ? (
                      <Link to={`/scans/${e.scanId}`}>a scan</Link>
                    ) : (
                      "Aegis"
                    )}
                  </div>
                  {e.note && <p>{e.note}</p>}
                  <time dateTime={e.at}>{dateTime(e.at)}</time>
                </li>
              ))}
            </ol>
            {can("analyst") && (
              <form
                className="stack"
                onSubmit={(e) => {
                  e.preventDefault();
                  send.mutate({ note });
                }}
              >
                <Field label="Add a note">
                  {(p) => (
                    <textarea {...p} rows={2} value={note} onChange={(e) => setNote(e.target.value)} maxLength={2000} />
                  )}
                </Field>
                <Button type="submit" disabled={!note.trim()} busy={busy(undefined)}>
                  Add note
                </Button>
              </form>
            )}
          </Panel>
        </div>
      </div>
      <Dialog open={accepting} onClose={() => setAccepting(false)} title="Accept this risk">
        <form
          className="stack"
          onSubmit={(e) => {
            e.preventDefault();
            const d = new FormData(e.currentTarget);
            send.mutate({
              status: "accepted",
              note: String(d.get("note")),
              acceptedUntil: new Date(Date.now() + Number(d.get("days")) * 86_400_000).toISOString(),
            });
          }}
        >
          <p>
            The finding leaves the open list until the date you choose, then returns. It keeps counting toward posture,
            because the exposure is still there.
          </p>
          <Field label="Why is it acceptable?">
            {(p) => <textarea {...p} name="note" rows={3} required maxLength={2000} />}
          </Field>
          <Field label="Review again in">
            {(p) => (
              <select {...p} name="days" defaultValue="90">
                <option value="30">30 days</option>
                <option value="90">90 days</option>
                <option value="180">180 days</option>
                <option value="365">1 year</option>
              </select>
            )}
          </Field>
          <Failure of={[send]} />
          <div className="row end">
            <Button onClick={() => setAccepting(false)}>Cancel</Button>
            <Button type="submit" variant="primary" busy={send.isPending}>
              Accept risk
            </Button>
          </div>
        </form>
      </Dialog>
    </>
  );
}
