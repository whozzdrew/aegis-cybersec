import { useEffect, useState } from "react";
import { Link, useParams } from "react-router";
import {
  isActive,
  type Page,
  type ScanRow,
  type ScanSummary,
  type Severity,
  TIERS,
  useApi,
  useOrg,
  useSend,
} from "../api";
import { cap, dateTime, duration, plural } from "../format";
import {
  Button,
  Empty,
  Failure,
  Host,
  Load,
  Notice,
  PageHead,
  Pager,
  Panel,
  SearchInput,
  SeverityTag,
  Tag,
  Time,
  useFilters,
  useTitle,
  useToast,
} from "../ui";

const by = (s: ScanRow) => (s.trigger === "scheduled" ? "Schedule" : s.requestedBy);
const n = (x = 0) => x.toLocaleString("en");

export function Scans() {
  useTitle("Scans");
  const f = useFilters();
  const q = useApi<Page<ScanRow>>(`/scans?limit=50&offset=${f.offset}`, {
    keep: true,
    refetchInterval: (x) => (x.state.data?.items.some(isActive) ? 2500 : false),
  });
  return (
    <>
      <PageHead title="Scans" sub="Each scan lists every request it made" />
      <Panel flush>
        <Load q={q} rows={6}>
          {(d) =>
            d.items.length === 0 ? (
              <Empty title="No scans yet">
                <p>
                  Verify a <Link to="/domains">domain</Link> to start the first one.
                </p>
              </Empty>
            ) : (
              <table className="tbl">
                <thead>
                  <tr>
                    <th scope="col">Domain</th>
                    <th scope="col">Status</th>
                    <th scope="col" className="hide-s">
                      Hosts
                    </th>
                    <th scope="col" className="hide-s">
                      Changes
                    </th>
                    <th scope="col" className="hide-s">
                      Requests
                    </th>
                    <th scope="col" className="hide-m">
                      Took
                    </th>
                    <th scope="col" className="hide-m">
                      Started by
                    </th>
                    <th scope="col">Started</th>
                  </tr>
                </thead>
                <tbody>
                  {d.items.map((s) => (
                    <tr key={s.id}>
                      <td>
                        <Link className="cover host" to={`/scans/${s.id}`}>
                          {s.root}
                        </Link>
                      </td>
                      <td>
                        <Tag value={s.status} />
                      </td>
                      <td className="hide-s">{n(s.stats.probed)}</td>
                      <td className="hide-s">{n(s.stats.changes)}</td>
                      <td className="hide-s">{n(s.stats.requests)}</td>
                      <td className="hide-m nowrap">{duration(s.startedAt, s.finishedAt)}</td>
                      <td className="hide-m">{by(s)}</td>
                      <td className="nowrap">
                        <Time at={s.createdAt} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )
          }
        </Load>
      </Panel>
      {q.data && <Pager noun="scans" total={q.data.total} limit={50} offset={f.offset} onChange={f.page} />}
    </>
  );
}

interface Detail extends ScanRow {
  summary?: ScanSummary;
  events: { kind: string; id: string; title: string; severity: Severity; hostname: string }[];
  changes: { id: number; title: string; significance: string; assetId: string; hostname: string }[];
}
const SOURCES: Record<string, string> = {
  certificateTransparency: "Certificate transparency",
  commonNames: "Conventional names",
  subdomains: "Subdomains",
};

export function ScanPage() {
  const { id } = useParams();
  const { can } = useOrg();
  const toast = useToast();
  const q = useApi<Detail>(`/scans/${id}`, { refetchInterval: (x) => (isActive(x.state.data) ? 2000 : false) });
  const cancel = useSend<void>(
    () => ({ path: `/scans/${id}/cancel` }),
    () => toast("Scan stopped"),
  );
  useTitle(q.data ? `Scan of ${q.data.root}` : "Scan");
  return (
    <Load q={q} rows={10}>
      {(s) => {
        const live = isActive(s);
        const { probed = 0, total = 0 } = s.stats;
        return (
          <>
            <PageHead
              back={{ to: "/scans", label: "Scans" }}
              title={
                <>
                  Scan of <span className="host">{s.root}</span>
                </>
              }
              sub={
                <>
                  Started by {by(s)}, {dateTime(s.createdAt)}
                </>
              }
              actions={
                live &&
                can("analyst") && (
                  <Button variant="danger" busy={cancel.isPending} onClick={() => cancel.mutate()}>
                    Stop scan
                  </Button>
                )
              }
            />
            <div className="meta">
              <Tag value={s.status} />
              {s.finishedAt && s.startedAt && <span>Took {duration(s.startedAt, s.finishedAt)}</span>}
            </div>
            {live && (
              <div className="progress">
                <progress value={total ? probed : undefined} max={total || 1} aria-label="Hosts probed" />
                <p className="note" role="status">
                  {s.status === "queued"
                    ? "Waiting for a worker."
                    : total
                      ? `${probed} of ${total} hosts probed.`
                      : "Confirming ownership and discovering hosts."}
                </p>
              </div>
            )}
            {s.error && <Notice tone={s.status === "failed" ? "bad" : "warn"}>{s.error}</Notice>}
            <Failure of={[cancel]} />
            {s.stats.warnings?.map((w) => (
              <Notice key={w} tone="warn">
                {w}
              </Notice>
            ))}
            {!live && s.summary && <Summary summary={s.summary} />}
            <dl className="stats">
              {(
                [
                  ["Hosts probed", probed],
                  ["New assets", s.stats.newAssets],
                  ["Changes", s.stats.changes],
                  ["Requests made", s.stats.requests],
                ] as const
              ).map(([l, v]) => (
                <div key={l}>
                  <dt>{l}</dt>
                  <dd>{n(v)}</dd>
                </div>
              ))}
            </dl>
            <div className="stack-l">
              <div className="split even">
                <Panel title="Finding updates" flush>
                  {s.events.length === 0 ? (
                    <Empty title={live ? "None so far" : "No finding opened or closed"} />
                  ) : (
                    <ul className="list scroll">
                      {s.events.map((e) => (
                        <li key={e.id + e.kind}>
                          <Link to={`/findings/${e.id}`}>
                            <span className="grow">
                              <b>
                                {cap(e.kind)}: {e.title}
                              </b>
                              <Host>{e.hostname}</Host>
                            </span>
                            <SeverityTag level={e.severity} />
                          </Link>
                        </li>
                      ))}
                    </ul>
                  )}
                </Panel>
                <Panel title="Changes seen" flush>
                  {s.changes.length === 0 ? (
                    <Empty title={live ? "None so far" : "Nothing changed"} />
                  ) : (
                    <ul className="list scroll">
                      {s.changes.map((c) => (
                        <li key={c.id}>
                          <Link to={`/assets/${c.assetId}#changes`}>
                            <span className={`mark ${c.significance}`} aria-hidden="true" />
                            <span className="grow">
                              <b>{c.title}</b>
                              <Host>{c.hostname}</Host>
                            </span>
                          </Link>
                        </li>
                      ))}
                    </ul>
                  )}
                </Panel>
              </div>
              {s.stats.sources && Object.keys(s.stats.sources).length > 0 && (
                <Panel title="Where names came from">
                  <dl className="kv">
                    {Object.entries(s.stats.sources).map(([k, v]) => (
                      <div key={k}>
                        <dt>{SOURCES[k] ?? k}</dt>
                        <dd>
                          {v.status === "unavailable" && (
                            <>
                              <Tag value="failed" label="Unavailable." />{" "}
                            </>
                          )}
                          {v.detail}
                        </dd>
                      </div>
                    ))}
                  </dl>
                </Panel>
              )}
              <Receipts id={s.id} live={live} />
            </div>
          </>
        );
      }}
    </Load>
  );
}

/** CodeRabbit-style read of a finished scan: one headline, a few lines, and the triage split. */
function Summary({ summary }: { summary: ScanSummary }) {
  return (
    <Panel className="summary">
      <p className="headline">{summary.headline}</p>
      {summary.lines.length > 0 && (
        <ul>
          {summary.lines.map((line, i) => (
            // biome-ignore lint/suspicious/noArrayIndexKey: summary lines are a fixed, order-stable list
            <li key={i}>{line}</li>
          ))}
        </ul>
      )}
      <div className="counts">
        {TIERS.map((t) => (
          <span key={t} className={t}>
            <i aria-hidden="true" />
            <b>{n(summary.counts[t])}</b> {t}
          </span>
        ))}
      </div>
    </Panel>
  );
}

interface Receipt {
  id: number;
  at: string;
  proto: string;
  host: string;
  address: string | null;
  port: number | null;
  detail: string;
  outcome: string;
  ms: number;
}
function Receipts({ id, live }: { id: string; live: boolean }) {
  const [proto, setProto] = useState("");
  const [host, setHost] = useState("");
  const [offset, setOffset] = useState(0);
  const qs = new URLSearchParams({
    limit: "50",
    offset: String(offset),
    ...(proto ? { proto } : {}),
    ...(host ? { q: host } : {}),
  });
  const q = useApi<Page<Receipt>>(`/scans/${id}/receipts?${qs}`, { keep: true, refetchInterval: live ? 3000 : false });
  // The last batch lands as the scan ends, after the final poll.
  const { refetch } = q;
  useEffect(() => {
    if (!live) void refetch();
  }, [live, refetch]);
  return (
    <Panel title="Receipts" aside={q.data && <span className="dim">{plural(q.data.total, "request")}</span>} flush>
      <div className="filters inset">
        <select
          aria-label="Protocol"
          value={proto}
          onChange={(e) => {
            setProto(e.target.value);
            setOffset(0);
          }}
        >
          <option value="">All protocols</option>
          {["dns", "tcp", "tls", "http", "https"].map((p) => (
            <option key={p} value={p}>
              {p.toUpperCase()}
            </option>
          ))}
        </select>
        <SearchInput
          label="Filter by host"
          value={host}
          onChange={(v) => {
            setHost(v);
            setOffset(0);
          }}
        />
      </div>
      <Load q={q} rows={6}>
        {(d) =>
          d.items.length === 0 ? (
            <Empty title={proto || host ? "No requests match" : "No requests recorded"}>
              {!(proto || host) && !live && <p>Receipts are deleted after the retention period, 90 days by default.</p>}
            </Empty>
          ) : (
            // biome-ignore lint/a11y/noNoninteractiveTabindex: a scrollable region must be reachable by keyboard
            <section className="scroll-x" tabIndex={0} aria-label="Request list">
              <table className="tbl mono small">
                <thead>
                  <tr>
                    <th scope="col">Time (UTC)</th>
                    <th scope="col">Protocol</th>
                    <th scope="col">Host</th>
                    <th scope="col">Address</th>
                    <th scope="col">Request</th>
                    <th scope="col">Outcome</th>
                    <th scope="col" className="num">
                      ms
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {d.items.map((r) => (
                    <tr key={r.id}>
                      <td>{r.at.slice(11, 23)}</td>
                      <td>{r.proto.toUpperCase()}</td>
                      <td>{r.host}</td>
                      <td>{r.address ? `${r.address}:${r.port}` : "resolver"}</td>
                      <td>{r.detail}</td>
                      <td>{r.outcome}</td>
                      <td className="num">{r.ms}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </section>
          )
        }
      </Load>
      {q.data && <Pager noun="receipts" total={q.data.total} limit={50} offset={offset} onChange={setOffset} />}
    </Panel>
  );
}
