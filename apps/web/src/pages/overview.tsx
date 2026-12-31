import { Link } from "react-router";
import { type ChangeRow, type FindingRow, LEVELS, type ScanRow, type Severity, useApi, useOrg } from "../api";
import { CertificateHorizon, type CertPoint, Trend, type TrendPoint } from "../charts";
import { plural } from "../format";
import { Empty, Host, Load, Notice, PageHead, Panel, SeverityTag, Time, useTitle } from "../ui";
import { AddDomain } from "./domains";

interface Data {
  posture: number | null;
  scannedAssets: number;
  unassessedAssets?: number;
  tiers: { urgent: number; high: number; later: number };
  severity: Partial<Record<Severity, number>>;
  history: TrendPoint[];
  top: FindingRow[];
  changes: (Omit<ChangeRow, "assetId"> & { assetId: string | null })[];
  certificates: CertPoint[];
  domains: { id: string; root: string; status: string }[];
  lastScan: ScanRow | null;
  week: { opened: number; resolved: number };
  unknownChecks: number;
}

export function Overview() {
  useTitle("Overview");
  const { org } = useOrg();
  const q = useApi<Data>("/overview");
  const s = q.data?.lastScan;
  return (
    <>
      <PageHead
        title="Overview"
        sub={
          s ? (
            <>
              Last scan of{" "}
              <Link to={`/scans/${s.id}`}>
                <Host>{s.root}</Host>
              </Link>{" "}
              {s.status === "failed" ? "failed" : "finished"} <Time at={s.finishedAt} />
            </>
          ) : (
            org.name
          )
        }
      />
      <Load q={q} rows={8}>
        {(d) => (d.domains.length === 0 ? <Start /> : <Board d={d} />)}
      </Load>
    </>
  );
}

function Start() {
  const { can } = useOrg();
  return (
    <Panel className="start">
      <h2>Add the first domain you own</h2>
      <p>
        Aegis scans nothing until you prove control of a domain with a DNS record or a file. Then it finds the hosts
        beneath it, records what each one exposes, and tells you what to fix first.
      </p>
      {can("admin") ? <AddDomain /> : <Notice>An administrator needs to add a domain.</Notice>}
    </Panel>
  );
}

function Board({ d }: { d: Data }) {
  const open = LEVELS.reduce((n, l) => n + (d.severity[l] ?? 0), 0);
  return (
    <div className="stack-l">
      {d.domains.map((x) =>
        x.status === "lapsed" ? (
          <Notice key={x.id} tone="bad">
            Scanning of <Host>{x.root}</Host> has stopped because ownership can no longer be confirmed.{" "}
            <Link to={`/domains/${x.id}`}>Verify it again</Link>
          </Notice>
        ) : x.status === "pending" ? (
          <Notice key={x.id} tone="warn">
            <Host>{x.root}</Host> is waiting for proof of ownership. <Link to={`/domains/${x.id}`}>Verify it</Link>
          </Notice>
        ) : null,
      )}
      {d.lastScan?.status === "failed" && (
        <Notice tone="bad">
          The last scan of <Host>{d.lastScan.root}</Host> failed, so what follows may be out of date.{" "}
          <Link to={`/scans/${d.lastScan.id}`}>See why</Link>
        </Notice>
      )}

      <nav className="triage-strip" aria-label="Priorities">
        {(
          [
            ["urgent", "Urgent", d.tiers.urgent],
            ["high", "High", d.tiers.high],
            ["later", "Later", d.tiers.later],
          ] as const
        ).map(([tier, label, count]) => (
          <Link key={tier} to="/triage" className={`tri ${tier}`} aria-label={`${count} ${label}, open priorities`}>
            <b>{count}</b>
            <span>{label}</span>
          </Link>
        ))}
      </nav>

      <section className="posture" aria-label="Posture">
        <div>
          <p className="label">Posture</p>
          {d.posture === null ? (
            <p className="figure none">Not scored</p>
          ) : (
            <p className="figure">
              {d.posture}
              <span>/100</span>
            </p>
          )}
          <p className="note">
            {d.posture === null ? (
              "The score appears once a scan has reached at least one asset."
            ) : (
              <>
                100 minus the worst unresolved risk on each asset, averaged over {plural(d.scannedAssets, "asset")} by
                criticality.
              </>
            )}
            {!!d.unassessedAssets && (
              <>
                {" "}
                {plural(d.unassessedAssets, "asset")} could not be assessed and{" "}
                {d.unassessedAssets === 1 ? "is" : "are"} left out.
              </>
            )}
          </p>
        </div>
        <div className="sevs">
          <p className="label">{plural(open, "open finding")}</p>
          <ul>
            {LEVELS.map((l) => (
              <li key={l}>
                <Link to={`/findings?severity=${l}`}>
                  <SeverityTag level={l} />
                  <b>{d.severity[l] ?? 0}</b>
                </Link>
              </li>
            ))}
          </ul>
          <p className="note">
            Last 7 days: {d.week.opened} opened, {d.week.resolved} resolved.
            {d.unknownChecks > 0 && <> {plural(d.unknownChecks, "check")} could not be completed.</>}
          </p>
        </div>
        <div className="trend">
          <p className="label">Posture over 90 days</p>
          {d.history.length > 1 ? (
            <Trend points={d.history} />
          ) : (
            <p className="note">
              {d.history.length === 1
                ? "One day recorded so far. The trend starts with the second."
                : "Recorded once a day after scans."}
            </p>
          )}
        </div>
      </section>

      <div className="split">
        <Panel title="Fix first" aside={<Link to="/findings">All findings</Link>} flush>
          {d.top.length === 0 ? (
            <Empty title={d.scannedAssets ? "No open findings" : "Nothing scanned yet"}>
              <p>
                {d.scannedAssets
                  ? "Every check that ran has passed or been accepted."
                  : "Findings appear after the first scan."}
              </p>
            </Empty>
          ) : (
            <ol className="list">
              {d.top.map((f) => (
                <li key={f.id}>
                  <Link to={`/findings/${f.id}`}>
                    <span className={`risk ${f.severity}`} title="Priority out of 100">
                      {f.risk}
                    </span>
                    <span className="grow">
                      <b>{f.title}</b>
                      <Host>{f.hostname}</Host>
                    </span>
                    <SeverityTag level={f.severity} />
                  </Link>
                </li>
              ))}
            </ol>
          )}
        </Panel>
        <Panel title="What changed" aside={<Link to="/changes">All changes</Link>} flush>
          {d.changes.length === 0 ? (
            <Empty title="No changes recorded">
              <p>Changes appear from the second scan on.</p>
            </Empty>
          ) : (
            <ul className="list">
              {d.changes.map((c) => (
                <li key={c.id}>
                  <Link to={c.assetId ? `/assets/${c.assetId}#changes` : `/scans/${c.scanId}`}>
                    <span className={`mark ${c.significance}`} aria-hidden="true" />
                    <span className="grow">
                      <b>{c.title}</b>
                      <Host>{c.hostname}</Host>
                    </span>
                    <Time at={c.at} />
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </Panel>
      </div>
      <Panel title="Certificate expiry">
        {d.certificates.length ? (
          <CertificateHorizon certs={d.certificates} />
        ) : (
          <p className="note">No certificates observed yet.</p>
        )}
      </Panel>
    </div>
  );
}
