import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router";
import { api, type Severity, useApi, useOrg, useSend } from "../api";
import { cap, date, dateTime, plural, words } from "../format";
import {
  Button,
  Confirm,
  Dialog,
  Empty,
  Failure,
  Field,
  Host,
  Load,
  PageHead,
  Panel,
  SeverityTag,
  Tag,
  Time,
  useTitle,
  useToast,
} from "../ui";

interface List {
  reports: {
    id: string;
    periodStart: string;
    periodEnd: string;
    createdBy: string;
    createdAt: string;
    posture: number | null;
    opened: number;
    resolved: number;
  }[];
  schedules: {
    id: string;
    frequency: string;
    hour: number;
    weekday: number;
    timezone: string;
    recipients: string[];
    nextRunAt: string;
  }[];
}
const DAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];
const clock = (h: number) => `${String(h).padStart(2, "0")}:00`;

export function Reports() {
  useTitle("Reports");
  const { can } = useOrg();
  const nav = useNavigate();
  const toast = useToast();
  const q = useApi<List>("/reports");
  const [days, setDays] = useState("30");
  const [adding, setAdding] = useState(false);
  const [removing, setRemoving] = useState<string | null>(null);
  const make = useSend<void, { id: string }>(
    () => ({ path: "/reports", body: { days: Number(days) } }),
    (r) => nav(`/reports/${r.id}`),
  );
  const drop = useSend<string>(
    (id) => ({ path: `/report-schedules/${id}`, method: "DELETE" }),
    () => {
      toast("Schedule removed");
      setRemoving(null);
    },
  );
  return (
    <>
      <PageHead
        title="Reports"
        sub="What was found, fixed and changed over a period"
        actions={
          can("analyst") && (
            <>
              <select aria-label="Period" value={days} onChange={(e) => setDays(e.target.value)}>
                {[7, 30, 90].map((x) => (
                  <option key={x} value={x}>
                    Last {x} days
                  </option>
                ))}
              </select>
              <Button variant="primary" busy={make.isPending} onClick={() => make.mutate()}>
                Create report
              </Button>
            </>
          )
        }
      />
      <Failure of={[make]} />
      <Load q={q} rows={6}>
        {(d) => (
          <div className="stack-l">
            <Panel flush>
              {d.reports.length === 0 ? (
                <Empty title="No reports yet">
                  <p>Create one now, or schedule them below.</p>
                </Empty>
              ) : (
                <table className="tbl">
                  <thead>
                    <tr>
                      <th scope="col">Period</th>
                      <th scope="col">Posture</th>
                      <th scope="col" className="hide-s">
                        Opened
                      </th>
                      <th scope="col" className="hide-s">
                        Resolved
                      </th>
                      <th scope="col" className="hide-m">
                        Created by
                      </th>
                      <th scope="col">Created</th>
                    </tr>
                  </thead>
                  <tbody>
                    {d.reports.map((r) => (
                      <tr key={r.id}>
                        <td>
                          <Link className="cover" to={`/reports/${r.id}`}>
                            {date(r.periodStart)} to {date(r.periodEnd)}
                          </Link>
                        </td>
                        <td>{r.posture ?? <span className="dim">Not scored</span>}</td>
                        <td className="hide-s">{r.opened}</td>
                        <td className="hide-s">{r.resolved}</td>
                        <td className="hide-m">{cap(r.createdBy)}</td>
                        <td className="nowrap">
                          <Time at={r.createdAt} />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </Panel>
            <Panel
              title="Schedules"
              aside={can("admin") && <Button onClick={() => setAdding(true)}>New schedule</Button>}
              flush
            >
              {d.schedules.length === 0 ? (
                <Empty title="No schedules" />
              ) : (
                <ul className="list">
                  {d.schedules.map((s) => (
                    <li key={s.id}>
                      <div>
                        <span className="grow">
                          <b>
                            {cap(s.frequency)}
                            {s.frequency === "weekly" && ` on ${DAYS[s.weekday - 1]}`} at {clock(s.hour)}
                          </b>
                          <small>
                            {s.timezone}.{" "}
                            {s.recipients.length
                              ? `Emailed to ${s.recipients.join(", ")}.`
                              : "Saved here, not emailed."}{" "}
                            Next {dateTime(s.nextRunAt)}.
                          </small>
                        </span>
                        {can("admin") && (
                          <Button
                            variant="ghost"
                            onClick={() => setRemoving(s.id)}
                            aria-label={`Remove ${s.frequency} schedule`}
                          >
                            Remove
                          </Button>
                        )}
                      </div>
                    </li>
                  ))}
                </ul>
              )}
            </Panel>
          </div>
        )}
      </Load>
      <NewSchedule open={adding} onClose={() => setAdding(false)} />
      <Confirm
        open={!!removing}
        onClose={() => setRemoving(null)}
        title="Remove this schedule?"
        action="Remove schedule"
        busy={drop.isPending}
        error={drop.error}
        onConfirm={() => removing && drop.mutate(removing)}
      >
        <p>Reports already created are kept.</p>
      </Confirm>
    </>
  );
}

function NewSchedule({ open, onClose }: { open: boolean; onClose: () => void }) {
  const toast = useToast();
  const [freq, setFreq] = useState("weekly");
  const status = useQuery<{ emailConfigured: boolean }>({ queryKey: ["status"], queryFn: () => api("/status") });
  const tz = Intl.DateTimeFormat().resolvedOptions().timeZone;
  const m = useSend<object>(
    (body) => ({ path: "/report-schedules", body }),
    () => {
      toast("Schedule created");
      onClose();
    },
  );
  return (
    <Dialog
      open={open}
      onClose={() => {
        m.reset();
        onClose();
      }}
      title="New report schedule"
    >
      <form
        className="stack"
        onSubmit={(e) => {
          e.preventDefault();
          const f = new FormData(e.currentTarget);
          m.mutate({
            frequency: freq,
            hour: Number(f.get("hour")),
            weekday: Number(f.get("weekday") ?? 1),
            timezone: tz,
            recipients: words(f.get("recipients")),
          });
        }}
      >
        <div className="cols">
          <Field label="Frequency">
            {(p) => (
              <select {...p} value={freq} onChange={(e) => setFreq(e.target.value)}>
                <option value="daily">Daily</option>
                <option value="weekly">Weekly</option>
                <option value="monthly">Monthly, on the 1st</option>
              </select>
            )}
          </Field>
          {freq === "weekly" && (
            <Field label="Day">
              {(p) => (
                <select {...p} name="weekday">
                  {DAYS.map((x, i) => (
                    <option key={x} value={i + 1}>
                      {x}
                    </option>
                  ))}
                </select>
              )}
            </Field>
          )}
          <Field label="Time">
            {(p) => (
              <select {...p} name="hour" defaultValue="8">
                {Array.from({ length: 24 }, (_, h) => (
                  <option key={h} value={h}>
                    {clock(h)}
                  </option>
                ))}
              </select>
            )}
          </Field>
        </div>
        <Field
          label="Email to"
          hint={
            status.data?.emailConfigured === false
              ? "Email is not set up on this server, so reports are only saved here. Set SMTP_URL to enable it."
              : `Separate addresses with commas, or leave empty to only save it here. Times are in ${tz}.`
          }
        >
          {(p) => (
            <input {...p} name="recipients" type="text" inputMode="email" disabled={!status.data?.emailConfigured} />
          )}
        </Field>
        <Failure of={[m]} />
        <div className="row end">
          <Button onClick={onClose}>Cancel</Button>
          <Button type="submit" variant="primary" busy={m.isPending}>
            Create schedule
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

interface Report {
  id: string;
  periodStart: string;
  periodEnd: string;
  createdAt: string;
  content: {
    organization: string;
    posture: number | null;
    postureBefore: number | null;
    assets: number;
    opened: number;
    resolved: number;
    accepted: number;
    domains: { root: string; status: string }[];
    top: { title: string; hostname: string; severity: Severity; risk: number; openedAt: string }[];
    changes: { title: string; hostname: string; at: string }[];
    expiring: { hostname: string; expires: string }[];
    scans: { completed: number; failed: number; requests: number };
  };
}

export function ReportPage() {
  const { id } = useParams();
  const { org } = useOrg();
  const q = useApi<Report>(`/reports/${id}`);
  useTitle("Report");
  return (
    <Load q={q} rows={10}>
      {({ content: c, ...r }) => {
        const delta = c.posture !== null && c.postureBefore !== null ? c.posture - c.postureBefore : 0;
        return (
          <>
            <PageHead
              back={{ to: "/reports", label: "Reports" }}
              title={`${date(r.periodStart)} to ${date(r.periodEnd)}`}
              sub={`${c.organization}, created ${dateTime(r.createdAt)}`}
              actions={
                <a className="btn plain" href={`/api/v1/orgs/${org.id}/reports/${r.id}/html`} download>
                  Download as HTML
                </a>
              }
            />
            <dl className="stats">
              {(
                [
                  ["Posture", c.posture ?? "Not scored"],
                  ["Scanned assets", c.assets],
                  ["Opened", c.opened],
                  ["Resolved", c.resolved],
                  ["Accepted", c.accepted],
                ] as const
              ).map(([l, v]) => (
                <div key={l}>
                  <dt>{l}</dt>
                  <dd>
                    {v}
                    {l === "Posture" && delta !== 0 && (
                      <small>
                        {delta > 0 ? "+" : "−"}
                        {Math.abs(delta)}
                      </small>
                    )}
                  </dd>
                </div>
              ))}
            </dl>
            <div className="stack-l">
              <Panel title="Fix first" flush>
                {c.top.length === 0 ? (
                  <Empty title="No open findings" />
                ) : (
                  <table className="tbl">
                    <thead>
                      <tr>
                        <th scope="col" className="num">
                          Priority
                        </th>
                        <th scope="col">Finding</th>
                        <th scope="col">Severity</th>
                        <th scope="col" className="hide-s">
                          Open since
                        </th>
                      </tr>
                    </thead>
                    <tbody>
                      {c.top.map((t) => (
                        <tr key={t.title + t.hostname}>
                          <td className="num">
                            <span className={`risk ${t.severity}`}>{t.risk}</span>
                          </td>
                          <td>
                            <b>{t.title}</b>
                            <Host>{t.hostname}</Host>
                          </td>
                          <td>
                            <SeverityTag level={t.severity} />
                          </td>
                          <td className="hide-s">{date(t.openedAt)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </Panel>
              <div className="split even">
                <Panel title="Important changes" flush>
                  {c.changes.length === 0 ? (
                    <Empty title="None in this period" />
                  ) : (
                    <ul className="list">
                      {c.changes.map((x, i) => (
                        <li key={i}>
                          <div>
                            <span className="grow">
                              <b>{x.title}</b>
                              <Host>{x.hostname}</Host>
                            </span>
                            <time>{date(x.at)}</time>
                          </div>
                        </li>
                      ))}
                    </ul>
                  )}
                </Panel>
                <Panel title="Certificates expiring within 45 days" flush>
                  {c.expiring.length === 0 ? (
                    <Empty title="None" />
                  ) : (
                    <ul className="list">
                      {c.expiring.map((x) => (
                        <li key={x.hostname}>
                          <div>
                            <span className="grow">
                              <Host>{x.hostname}</Host>
                            </span>
                            <time>{date(x.expires)}</time>
                          </div>
                        </li>
                      ))}
                    </ul>
                  )}
                </Panel>
              </div>
              <Panel title="Coverage">
                <p className="prose">
                  {plural(c.scans.completed, "completed scan")} and {c.scans.failed} failed made{" "}
                  {plural(c.scans.requests, "request")}.
                </p>
                <ul className="tags">
                  {c.domains.map((x) => (
                    <li key={x.root}>
                      <Host>{x.root}</Host> <Tag value={x.status} />
                    </li>
                  ))}
                </ul>
              </Panel>
            </div>
          </>
        );
      }}
    </Load>
  );
}
