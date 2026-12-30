import { Link, useNavigate } from "react-router";
import { useApi, useOrg, useSend } from "../api";
import { plural } from "../format";
import { Button, Empty, Field, Load, PageHead, Panel, Tag, Time, useTitle } from "../ui";

interface Row {
  id: string;
  root: string;
  status: string;
  subdomains: boolean;
  paused: boolean;
  nextScanAt: string | null;
  assets: number;
  lastScanAt: string | null;
}

export function AddDomain() {
  const nav = useNavigate();
  const m = useSend<string, { id: string }>(
    (domain) => ({ path: "/domains", body: { domain } }),
    (r) => nav(`/domains/${r.id}`),
  );
  return (
    <form
      className="inline-form"
      onSubmit={(e) => {
        e.preventDefault();
        m.mutate(String(new FormData(e.currentTarget).get("domain")));
      }}
    >
      <Field label="Domain" error={m.error?.message}>
        {(p) => (
          <input
            {...p}
            name="domain"
            className="mono"
            placeholder="example.com"
            required
            autoComplete="off"
            autoCapitalize="none"
            spellCheck={false}
          />
        )}
      </Field>
      <Button type="submit" variant="primary" busy={m.isPending}>
        Add domain
      </Button>
    </form>
  );
}

export function Domains() {
  useTitle("Domains");
  const { can } = useOrg();
  const q = useApi<Row[]>("/domains");
  return (
    <>
      <PageHead title="Domains" sub="The only names Aegis is allowed to scan" />
      <div className="stack-l">
        {can("admin") && (
          <Panel>
            <AddDomain />
          </Panel>
        )}
        <Panel flush>
          <Load q={q} rows={3}>
            {(d) =>
              d.length === 0 ? (
                <Empty title="No domains yet">
                  <p>Add a domain you own, then prove it with a DNS record or a file.</p>
                </Empty>
              ) : (
                <table className="tbl">
                  <thead>
                    <tr>
                      <th scope="col">Domain</th>
                      <th scope="col">Authorization</th>
                      <th scope="col" className="hide-s">
                        Scope
                      </th>
                      <th scope="col" className="hide-s">
                        Assets
                      </th>
                      <th scope="col" className="hide-m">
                        Last scan
                      </th>
                      <th scope="col" className="hide-m">
                        Next scan
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {d.map((x) => (
                      <tr key={x.id}>
                        <td>
                          <Link className="cover host" to={`/domains/${x.id}`}>
                            {x.root}
                          </Link>
                        </td>
                        <td>
                          <Tag value={x.status} label={x.status === "pending" ? "Needs proof" : undefined} />
                        </td>
                        <td className="hide-s">
                          {x.status === "pending" ? (
                            <span className="dim">Nothing yet</span>
                          ) : x.subdomains ? (
                            "Host and subdomains"
                          ) : (
                            "This host only"
                          )}
                        </td>
                        <td className="hide-s">{plural(x.assets, "host")}</td>
                        <td className="hide-m">
                          <Time at={x.lastScanAt} />
                        </td>
                        <td className="hide-m">
                          {x.paused ? (
                            "Paused"
                          ) : x.status === "verified" && x.nextScanAt ? (
                            <Time at={x.nextScanAt} />
                          ) : (
                            <span className="dim">None</span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )
            }
          </Load>
        </Panel>
      </div>
    </>
  );
}
