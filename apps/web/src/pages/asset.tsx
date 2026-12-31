import { useEffect } from "react";
import { Link, useLocation, useParams } from "react-router";
import { type ChangeRow, type Criticality, type FindingRow, useApi, useOrg, useSend } from "../api";
import { cap, date, daysUntil, issuerName, plural } from "../format";
import {
  Button,
  Empty,
  Failure,
  Field,
  Load,
  PageHead,
  Panel,
  SeverityTag,
  Tag,
  Time,
  useTitle,
  useToast,
} from "../ui";
import { ChangeItem } from "./changes";

interface Http {
  status: string;
  statusCode?: number;
  location?: string;
  title?: string;
  headers?: Record<string, string[]>;
}
interface Detail {
  id: string;
  hostname: string;
  domainId: string;
  root: string;
  state: string;
  criticality: Criticality;
  owner: string;
  tags: string[];
  notes: string;
  provenance: { source: string; detail: string };
  firstSeenAt: string;
  lastScannedAt: string | null;
  checks: { rule: string; state: "fail" | "pass" | "unknown"; note: string; name: string }[];
  observation: null | {
    observedAt: string;
    scanId: string;
    result: {
      dns: {
        status: string;
        addresses: string[];
        blockedAddresses: string[];
        cnameChain: string[];
        records: Record<string, string[]>;
        failedTypes: string[];
      };
      tls: {
        status: string;
        version?: string;
        cipher?: string;
        certificate?: { issuer: string; notAfter: string; names: string[] };
      };
      http: Http;
      https: Http;
      ports?: { port: number; service: string; category: string; status: string; banner?: string; unauth?: boolean }[];
      crawl?: {
        pagesVisited: number;
        endpoints: string[];
        technologies: string[];
      };
    };
  };
  findings: FindingRow[];
  changes: ChangeRow[];
}
const SOURCE: Record<string, string> = {
  root: "Verified root domain",
  certificate_transparency: "Certificate transparency",
  common_name: "Conventional name",
  reference: "Referenced by another asset",
  manual: "Added by hand",
};
const CONN: Record<string, string> = {
  refused: "Port closed",
  timeout: "No answer (timed out)",
  unreachable: "Unreachable",
  error: "Connection failed",
  skipped: "Not contacted",
  budget: "Skipped, request budget spent",
};
const web = (h: Http) =>
  h.status === "ok"
    ? [h.statusCode, h.location && `→ ${h.location}`, h.title && `“${h.title}”`].filter(Boolean).join(" ")
    : (CONN[h.status] ?? h.status);

export function AssetPage() {
  const { id } = useParams();
  const q = useApi<Detail>(`/assets/${id}`);
  useTitle(q.data?.hostname ?? "Asset");
  return (
    <Load q={q} rows={10}>
      {(a) => <Body a={a} />}
    </Load>
  );
}

const Row = ({ k, v, mono = true }: { k: string; v: React.ReactNode; mono?: boolean }) =>
  v ? (
    <div>
      <dt>{k}</dt>
      <dd className={mono ? "mono" : ""}>{v}</dd>
    </div>
  ) : null;

function Body({ a }: { a: Detail }) {
  const { hash } = useLocation();
  useEffect(() => {
    if (hash === "#changes") document.getElementById("changes")?.scrollIntoView();
  }, [hash]);
  const o = a.observation?.result;
  const cert = o?.tls.certificate;
  const open = a.findings.filter((f) => f.status !== "resolved").length;
  const order = { fail: 0, unknown: 1, pass: 2 };
  const count = (s: string) => a.checks.filter((c) => c.state === s).length;
  return (
    <>
      <PageHead
        back={{ to: "/assets", label: "Assets" }}
        title={<span className="host">{a.hostname}</span>}
        sub={
          <>
            {SOURCE[a.provenance.source] ?? a.provenance.source}
            {a.provenance.detail && a.provenance.source !== "root" && `: ${a.provenance.detail}`}. First seen{" "}
            {date(a.firstSeenAt)}.
          </>
        }
      />
      <div className="meta">
        <Tag value={a.state} />
        <span>
          In{" "}
          <Link to={`/domains/${a.domainId}`} className="host">
            {a.root}
          </Link>
        </span>
        <span>
          Scanned <Time at={a.lastScannedAt} />
        </span>
      </div>
      <div className="split">
        <div className="stack-l">
          <Panel title={open ? plural(open, "unresolved finding") : "Findings"} flush>
            {a.findings.length === 0 ? (
              <Empty title={a.lastScannedAt ? "No findings" : "Not scanned yet"} />
            ) : (
              <ol className="list">
                {a.findings.map((f) => (
                  <li key={f.id}>
                    <Link to={`/findings/${f.id}`}>
                      <span
                        className={`risk ${f.status === "resolved" ? "done" : f.severity}`}
                        title="Priority out of 100"
                      >
                        {f.risk}
                      </span>
                      <span className="grow">
                        <b>{f.title}</b>
                      </span>
                      {f.status === "open" ? <SeverityTag level={f.severity} /> : <Tag value={f.status} />}
                    </Link>
                  </li>
                ))}
              </ol>
            )}
          </Panel>
          {o && a.observation && (
            <Panel
              title="Latest observation"
              aside={
                <Link to={`/scans/${a.observation.scanId}`}>
                  <Time at={a.observation.observedAt} />
                </Link>
              }
            >
              <dl className="kv">
                <Row
                  k="Addresses"
                  v={
                    o.dns.addresses.join(", ") ||
                    (o.dns.status === "nxdomain"
                      ? "Name does not exist"
                      : o.dns.status === "error"
                        ? "Lookup failed"
                        : "None public")
                  }
                />
                <Row
                  k="Private addresses"
                  v={
                    o.dns.blockedAddresses.length > 0 && (
                      <>
                        {o.dns.blockedAddresses.join(", ")} <span className="dim">(never contacted)</span>
                      </>
                    )
                  }
                />
                <Row k="CNAME" v={o.dns.cnameChain.join(" → ")} />
                {Object.entries(o.dns.records).map(([k, v]) => (
                  <Row
                    key={k}
                    k={k}
                    v={
                      v.length > 0 &&
                      v.map((x) => (
                        <span key={x} className="block">
                          {x}
                        </span>
                      ))
                    }
                  />
                ))}
                <Row k="Failed lookups" v={o.dns.failedTypes.join(", ")} mono={false} />
                <Row k="HTTP" v={web(o.http)} />
                <Row k="HTTPS" v={web(o.https)} />
                <Row k="TLS" v={o.tls.version && `${o.tls.version}, ${o.tls.cipher}`} />
                <Row
                  k="Certificate"
                  v={
                    cert &&
                    `${issuerName(cert.issuer)}, ${daysUntil(cert.notAfter) < 0 ? "expired" : "expires"} ${date(cert.notAfter)}`
                  }
                  mono={false}
                />
                <Row k="Names on it" v={cert && (cert.names.join(", ") || "None")} />
                <Row k="Server" v={(o.https.headers ?? o.http.headers)?.server?.join(", ")} />
                <Row
                  k="Open ports"
                  v={
                    o.ports &&
                    (() => {
                      const openPorts = o.ports.filter((p) => p.status === "open");
                      return openPorts.length > 0
                        ? openPorts
                            .map(
                              (p) =>
                                `${p.port}/${p.service}${p.banner ? ` (${p.banner})` : ""}${p.unauth ? " [unauth]" : ""}`,
                            )
                            .join(", ")
                        : "None beyond 80/443";
                    })()
                  }
                />
                <Row
                  k="App crawl"
                  v={
                    o.crawl &&
                    `${o.crawl.pagesVisited} ${o.crawl.pagesVisited === 1 ? "page" : "pages"} checked, ${o.crawl.endpoints.length} ${o.crawl.endpoints.length === 1 ? "endpoint" : "endpoints"}${o.crawl.technologies.length ? ` · ${o.crawl.technologies.join(", ")}` : ""}`
                  }
                  mono={false}
                />
              </dl>
            </Panel>
          )}
          <div id="changes">
            <Panel title="Changes" flush>
              {a.changes.length === 0 ? (
                <Empty title="No changes recorded" />
              ) : (
                <ul className="log">
                  {a.changes.map((c) => (
                    <ChangeItem key={c.id} c={c}>
                      <Time at={c.at} />
                    </ChangeItem>
                  ))}
                </ul>
              )}
            </Panel>
          </div>
        </div>
        <div className="stack-l">
          <Context a={a} />
          {a.checks.length > 0 && (
            <Panel
              title="Checks"
              aside={
                <span className="dim">
                  {count("pass")} passed, {count("fail")} failed
                  {count("unknown") > 0 && `, ${count("unknown")} unknown`}
                </span>
              }
              flush
            >
              <ul className="checks">
                {[...a.checks]
                  .sort((x, y) => order[x.state] - order[y.state])
                  .map((c) => (
                    <li key={c.rule}>
                      <span className={`check ${c.state}`}>
                        {{ fail: "Failed", pass: "Passed", unknown: "Unknown" }[c.state]}
                      </span>
                      <span>
                        <b>{c.name}</b>
                        <small>{c.note}</small>
                      </span>
                    </li>
                  ))}
              </ul>
            </Panel>
          )}
        </div>
      </div>
    </>
  );
}

function Context({ a }: { a: Detail }) {
  const { can } = useOrg();
  const toast = useToast();
  const m = useSend<object>(
    (body) => ({ path: `/assets/${a.id}`, method: "PATCH", body }),
    () => toast("Saved"),
  );
  const ro = !can("analyst");
  const save = (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const d = new FormData(e.currentTarget);
    m.mutate({
      criticality: d.get("criticality"),
      owner: d.get("owner"),
      notes: d.get("notes"),
      tags: String(d.get("tags"))
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean),
    });
  };
  return (
    <Panel title="Business context">
      <form className="stack" key={a.id} onSubmit={save}>
        <Field label="Criticality" hint="Raises or lowers the priority of every finding on this host.">
          {(p) => (
            <select {...p} name="criticality" defaultValue={a.criticality} disabled={ro}>
              {["critical", "high", "normal", "low"].map((x) => (
                <option key={x} value={x}>
                  {cap(x)}
                </option>
              ))}
            </select>
          )}
        </Field>
        <Field label="Owner">
          {(p) => (
            <input
              {...p}
              name="owner"
              defaultValue={a.owner}
              disabled={ro}
              maxLength={200}
              placeholder="Team or person"
            />
          )}
        </Field>
        <Field label="Tags" hint="Separate with commas.">
          {(p) => <input {...p} name="tags" defaultValue={a.tags.join(", ")} disabled={ro} />}
        </Field>
        <Field label="Notes">
          {(p) => <textarea {...p} name="notes" defaultValue={a.notes} rows={3} disabled={ro} maxLength={5000} />}
        </Field>
        <Failure of={[m]} />
        {!ro && (
          <Button type="submit" busy={m.isPending}>
            Save
          </Button>
        )}
      </form>
    </Panel>
  );
}
