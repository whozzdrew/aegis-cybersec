import { Link } from "react-router";
import { type ChangeRow, type FindingRow, LEVELS, type ScanRow, type Severity, useApi, useOrg } from "../api";
import { BAND_LABEL, band, CertificateHorizon, type CertPoint, SeverityBars, Trend, type TrendPoint } from "../charts";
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

function Kpi({
  to,
  label,
  value,
  sub,
  accent,
}: {
  to: string;
  label: string;
  value: React.ReactNode;
  sub: React.ReactNode;
  accent?: boolean;
}) {
  return (
    <Link to={to} className="kpi">
      <span className="kpi-label">{label}</span>
      <span className={`kpi-value ${accent ? "accent" : ""}`}>{value}</span>
      <span className="kpi-sub">{sub}</span>
    </Link>
  );
}

function Board({ d }: { d: Data }) {
  const open = LEVELS.reduce((n, l) => n + (d.severity[l] ?? 0), 0);
  const delta = d.history.length > 1 && d.posture !== null ? d.posture - (d.history[0]?.posture ?? d.posture) : null;
  const b = d.posture === null ? null : band(d.posture);
  const lastScan = d.lastScan;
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
      {lastScan?.status === "failed" && (
        <Notice tone="bad">
          The last scan of <Host>{lastScan.root}</Host> failed, so what follows may be out of date.{" "}
          <Link to={`/scans/${lastScan.id}`}>See why</Link>
        </Notice>
      )}

      <section className="kpis" aria-label="Summary">
        <Link to={lastScan ? `/scans/${lastScan.id}` : "/scans"} className="kpi">
          <span className="kpi-label">Security posture</span>
          <span className="kpi-value">
            {d.posture === null ? "—" : d.posture}
            {d.posture !== null && <small>/100</small>}
          </span>
          <span className={`kpi-track ${b ?? ""}`} aria-hidden="true">
            <i style={{ width: `${d.posture ?? 0}%` }} />
          </span>
          <span className="kpi-sub">
            {d.posture === null ? "Not scored yet" : BAND_LABEL[b ?? "fair"]}
            {delta != null && delta !== 0 && (
              <span className={delta > 0 ? "up" : "down"}>
                {" "}
                {delta > 0 ? "↑" : "↓"} {Math.abs(delta)}
              </span>
            )}
          </span>
        </Link>
        <Kpi
          to="/triage"
          label="Urgent findings"
          value={d.tiers.urgent}
          accent={d.tiers.urgent > 0}
          sub={d.tiers.urgent ? "An attacker would hit these first" : "Nothing an attacker would hit first"}
        />
        <Kpi
          to="/findings"
          label="Open findings"
          value={open}
          sub={`${d.week.opened} opened · ${d.week.resolved} resolved this week`}
        />
        <Kpi
          to="/assets"
          label="Monitored assets"
          value={d.scannedAssets}
          sub={`across ${plural(d.domains.length, "domain")}`}
        />
      </section>

      <div className="split wide-left">
        <Panel title="Posture over 90 days" flush>
          <div className="chart-pad">
            {d.history.length > 1 ? (
              <Trend points={d.history} />
            ) : (
              <Empty title={d.history.length === 1 ? "One day recorded" : "No history yet"}>
                <p>
                  {d.history.length === 1
                    ? "The trend starts with the second day of scans."
                    : "Posture is recorded once a day after scans."}
                </p>
              </Empty>
            )}
          </div>
        </Panel>
        <Panel title="Findings by severity" flush>
          {open > 0 ? (
            <div className="chart-pad">
              <SeverityBars severity={d.severity} />
            </div>
          ) : (
            <Empty title="No open findings">
              <p>
                {d.scannedAssets
                  ? "Everything that ran has passed or been accepted."
                  : "Findings appear after the first scan."}
              </p>
            </Empty>
          )}
        </Panel>
      </div>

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
