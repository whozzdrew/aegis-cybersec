import { useState } from "react";
import { Link } from "react-router";
import { type Criticality, type Page, type Severity, useApi, useOrg, useSend } from "../api";
import { cap, daysUntil, plural } from "../format";
import {
  Button,
  CriticalityLabel,
  Dialog,
  Empty,
  Field,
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
  useToast,
} from "../ui";

interface Row {
  id: string;
  hostname: string;
  state: string;
  criticality: Criticality;
  owner: string;
  tags: string[];
  lastScannedAt: string | null;
  addresses: string[] | null;
  tlsExpires: string | null;
  findings: number;
  severity: Severity | null;
}
const LIMIT = 50;

export function Assets() {
  useTitle("Assets");
  const { can } = useOrg();
  const f = useFilters();
  const [adding, setAdding] = useState(false);
  const state = f.get("state") || "active";
  const sort = f.get("sort") || "risk";
  const qs = new URLSearchParams({ state, sort, limit: String(LIMIT), offset: String(f.offset) });
  for (const k of ["q", "criticality"]) if (f.get(k)) qs.set(k, f.get(k));
  const q = useApi<Page<Row>>(`/assets?${qs}`, { keep: true });
  const filtered = !!(f.get("q") || f.get("criticality"));
  return (
    <>
      <PageHead
        title="Assets"
        sub={q.data ? plural(q.data.total, "host") : "Hosts found inside your verified domains"}
        actions={can("analyst") && <Button onClick={() => setAdding(true)}>Add a host</Button>}
      />
      <div className="filters">
        <Segments
          label="State"
          value={state}
          options={[
            ["active", "Active"],
            ["gone", "Gone"],
            ["excluded", "Excluded"],
          ]}
          onChange={(v) => f.set("state", v === "active" ? null : v)}
        />
        <select
          aria-label="Criticality"
          value={f.get("criticality")}
          onChange={(e) => f.set("criticality", e.target.value || null)}
        >
          <option value="">Any criticality</option>
          {["critical", "high", "normal", "low"].map((x) => (
            <option key={x} value={x}>
              {cap(x)}
            </option>
          ))}
        </select>
        <select
          aria-label="Sort by"
          value={sort}
          onChange={(e) => f.set("sort", e.target.value === "risk" ? null : e.target.value)}
        >
          <option value="risk">Highest risk first</option>
          <option value="recent">Newest first</option>
          <option value="name">By name</option>
        </select>
        <SearchInput
          label="Filter by hostname, owner or tag"
          value={f.get("q")}
          onChange={(v) => f.set("q", v || null)}
        />
      </div>
      <Panel flush>
        <Load q={q} rows={8}>
          {(d) =>
            d.items.length === 0 ? (
              filtered ? (
                <Empty title="No assets match these filters">
                  <Button onClick={f.clear}>Clear filters</Button>
                </Empty>
              ) : (
                <Empty title={state === "active" ? "No assets yet" : `No ${state} assets`}>
                  <p>
                    {state === "active" ? (
                      <>
                        Hosts appear here after the first scan of a <Link to="/domains">verified domain</Link>.
                      </>
                    ) : state === "gone" ? (
                      "Hosts that stop resolving are kept here with their history."
                    ) : (
                      "Hosts you exclude in a domain's scope are listed here and never contacted."
                    )}
                  </p>
                </Empty>
              )
            ) : (
              <table className="tbl">
                <thead>
                  <tr>
                    <th scope="col">Host</th>
                    <th scope="col">Worst finding</th>
                    <th scope="col" className="hide-s">
                      Criticality
                    </th>
                    <th scope="col" className="hide-m">
                      Address
                    </th>
                    <th scope="col" className="hide-m">
                      Certificate
                    </th>
                    <th scope="col" className="hide-s">
                      Scanned
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {d.items.map((a) => {
                    const days = a.tlsExpires ? daysUntil(a.tlsExpires) : null;
                    const more = (a.addresses?.length ?? 0) - 1;
                    return (
                      <tr key={a.id}>
                        <td>
                          <Link className="cover host" to={`/assets/${a.id}`}>
                            {a.hostname}
                          </Link>
                          {(a.owner || a.tags.length > 0) && (
                            <span className="flag">{[a.owner, ...a.tags].filter(Boolean).join(", ")}</span>
                          )}
                        </td>
                        <td>
                          {a.severity ? (
                            <span className="pair">
                              <SeverityTag level={a.severity} />
                              <span className="dim">{a.findings} open</span>
                            </span>
                          ) : (
                            <span className="dim">{a.lastScannedAt ? "None" : "Not scanned"}</span>
                          )}
                        </td>
                        <td className="hide-s">
                          <CriticalityLabel value={a.criticality} />
                        </td>
                        <td className="hide-m mono dim">
                          {a.addresses?.[0] ?? "None"}
                          {more > 0 && ` +${more}`}
                        </td>
                        <td className="hide-m nowrap">
                          {days === null ? (
                            <span className="dim">None seen</span>
                          ) : days < 0 ? (
                            "Expired"
                          ) : (
                            plural(days, "day")
                          )}
                        </td>
                        <td className="hide-s nowrap">
                          {a.state === "active" ? <Time at={a.lastScannedAt} /> : <Tag value={a.state} />}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            )
          }
        </Load>
      </Panel>
      {q.data && <Pager noun="assets" total={q.data.total} limit={LIMIT} offset={f.offset} onChange={f.page} />}
      <AddHost open={adding} onClose={() => setAdding(false)} />
    </>
  );
}

function AddHost({ open, onClose }: { open: boolean; onClose: () => void }) {
  const toast = useToast();
  const m = useSend<string, { hostname: string }>(
    (hostname) => ({ path: "/assets", body: { hostname } }),
    (r) => {
      toast(`${r.hostname} added. The next scan will probe it.`);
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
      title="Add a host"
    >
      <form
        className="stack"
        onSubmit={(e) => {
          e.preventDefault();
          m.mutate(String(new FormData(e.currentTarget).get("hostname")));
        }}
      >
        <Field label="Hostname" hint="It must be inside a domain you have verified." error={m.error?.message}>
          {(p) => (
            <input
              {...p}
              name="hostname"
              className="mono"
              placeholder="app.example.com"
              required
              autoComplete="off"
              autoCapitalize="none"
              spellCheck={false}
            />
          )}
        </Field>
        <div className="row end">
          <Button onClick={onClose}>Cancel</Button>
          <Button type="submit" variant="primary" busy={m.isPending}>
            Add host
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
