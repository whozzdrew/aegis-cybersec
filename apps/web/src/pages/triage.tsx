import { Link } from "react-router";
import { TIERS, type Triage, type TriageItem, type TriageTier, useApi } from "../api";
import { plural } from "../format";
import { Empty, Host, Load, PageHead, Panel, SeverityTag, useTitle } from "../ui";

const TIER: Record<TriageTier, { label: string; descriptor: string; empty: string }> = {
  urgent: {
    label: "Urgent",
    descriptor: "Fix today",
    empty: "Nothing an attacker would hit first.",
  },
  high: {
    label: "High",
    descriptor: "Soon, not today",
    empty: "Nothing waiting in this bucket.",
  },
  later: {
    label: "Later",
    descriptor: "When you have time",
    empty: "Nothing to tidy up here.",
  },
};

export function TriagePage() {
  useTitle("Priorities");
  const q = useApi<Triage>("/triage");
  return (
    <>
      <PageHead
        title="Priorities"
        sub="What to fix today, what can wait, and what to leave for later — sorted by how exposed and exploitable each finding is."
      />
      <Load q={q} rows={9}>
        {(d) =>
          d.counts.urgent + d.counts.high + d.counts.later === 0 ? (
            <Panel>
              <Empty title="Nothing to prioritise yet">
                <p>
                  Aegis sorts findings into what to fix today and what can wait. They appear here once a scan finds
                  something worth acting on.
                </p>
                <Link to="/scans">See scans</Link>
              </Empty>
            </Panel>
          ) : (
            <div className="stack-l">
              {TIERS.map((t) => (
                <Column key={t} tier={t} count={d.counts[t]} items={d[t]} />
              ))}
            </div>
          )
        }
      </Load>
    </>
  );
}

function Column({ tier, count, items }: { tier: TriageTier; count: number; items: TriageItem[] }) {
  const meta = TIER[tier];
  return (
    <Panel
      className={`tier ${tier}`}
      flush
      title={
        <>
          {meta.label}
          <span className="tier-count">{count}</span>
        </>
      }
      aside={<span className="dim">{meta.descriptor}</span>}
    >
      {items.length === 0 ? (
        <Empty title={meta.empty} />
      ) : (
        <ol className="list" aria-label={`${meta.label} findings`}>
          {items.map((f) => (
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
      {count > items.length && (
        <p className="tier-more note">{plural(count - items.length, "more finding")} in this bucket.</p>
      )}
    </Panel>
  );
}
