import { Link } from "react-router";
import { type FindingRow, LEVELS, type Page, useApi } from "../api";
import { plural, relative } from "../format";
import {
  Button,
  Empty,
  Host,
  Load,
  PageHead,
  Pager,
  Panel,
  SearchInput,
  Segments,
  SeverityTag,
  Tag,
  Time,
  useFilters,
  useTitle,
} from "../ui";

const LIMIT = 50;
const OPEN = "open,acknowledged";
const NONE: Record<string, [string, string]> = {
  [OPEN]: ["No open findings", "Every check that ran has passed or been accepted."],
  accepted: ["No accepted risks", "Accept a finding to record why it is tolerated and until when."],
  resolved: ["Nothing resolved yet", "A finding resolves by itself when a scan sees that the condition is gone."],
};

export function Findings() {
  useTitle("Findings");
  const f = useFilters();
  const status = f.get("status") || OPEN;
  const picked = f.get("severity").split(",").filter(Boolean);
  const qs = new URLSearchParams({ status, limit: String(LIMIT), offset: String(f.offset) });
  for (const k of ["severity", "q"]) if (f.get(k)) qs.set(k, f.get(k));
  const q = useApi<Page<FindingRow>>(`/findings?${qs}`, { keep: true });
  const filtered = picked.length > 0 || !!f.get("q");
  const none = NONE[status] ?? ["No findings", ""];
  return (
    <>
      <PageHead
        title="Findings"
        sub={q.data ? `${plural(q.data.total, "finding")}, highest priority first` : "Highest priority first"}
      />
      <div className="filters">
        <Segments
          label="Status"
          value={status}
          options={[
            [OPEN, "Open"],
            ["accepted", "Accepted"],
            ["resolved", "Resolved"],
          ]}
          onChange={(v) => f.set("status", v === OPEN ? null : v)}
        />
        <fieldset className="chips">
          <legend className="sr">Severity</legend>
          {LEVELS.map((l) => (
            <label key={l} className="chip">
              <input
                type="checkbox"
                checked={picked.includes(l)}
                onChange={(e) =>
                  f.set(
                    "severity",
                    (e.target.checked ? [...picked, l] : picked.filter((x) => x !== l)).join(",") || null,
                  )
                }
              />
              <SeverityTag level={l} />
            </label>
          ))}
        </fieldset>
        <SearchInput label="Filter by title or hostname" value={f.get("q")} onChange={(v) => f.set("q", v || null)} />
      </div>
      <Panel flush>
        <Load q={q} rows={8}>
          {(d) =>
            d.items.length === 0 ? (
              filtered ? (
                <Empty title="No findings match these filters">
                  <Button onClick={f.clear}>Clear filters</Button>
                </Empty>
              ) : (
                <Empty title={none[0]}>
                  <p>{none[1]}</p>
                </Empty>
              )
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
                      Status
                    </th>
                    <th scope="col" className="hide-s">
                      {status === "resolved" ? "Resolved" : "Open since"}
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {d.items.map((x) => (
                    <tr key={x.id}>
                      <td className="num">
                        <span className={`risk ${x.status === "resolved" ? "done" : x.severity}`}>{x.risk}</span>
                      </td>
                      <td>
                        <Link className="cover" to={`/findings/${x.id}`}>
                          {x.title}
                        </Link>
                        <Host>{x.hostname}</Host>
                        {x.unverifiedReason && x.status !== "resolved" && (
                          <span className="flag">Not re-checked in the last scan</span>
                        )}
                        {x.regressed && <span className="flag">Came back after being fixed</span>}
                        {x.status === "accepted" && x.acceptedUntil && (
                          <span className="flag">Acceptance ends {relative(x.acceptedUntil)}</span>
                        )}
                      </td>
                      <td>
                        <SeverityTag level={x.severity} />
                      </td>
                      <td className="hide-s">
                        <Tag value={x.status} />
                      </td>
                      <td className="hide-s nowrap">
                        <Time at={status === "resolved" ? x.resolvedAt : x.openedAt} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )
          }
        </Load>
      </Panel>
      {q.data && <Pager noun="findings" total={q.data.total} limit={LIMIT} offset={f.offset} onChange={f.page} />}
    </>
  );
}
