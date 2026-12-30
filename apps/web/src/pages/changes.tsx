import type { ReactNode } from "react";
import { Link } from "react-router";
import { type ChangeRow, type Page, useApi } from "../api";
import { cap, dateTime, plural } from "../format";
import { Button, Empty, Host, Load, PageHead, Pager, Panel, SearchInput, Segments, useFilters, useTitle } from "../ui";

const text = (v: string | null) => (!v ? "absent" : /^\d{4}-\d\d-\d\dT[\d:.]+Z$/.test(v) ? dateTime(v) : v);
const arr = (v: string | string[] | null) => ([] as string[]).concat(v ?? []);

/** Lists show only what was added and removed. Single values show before and after. */
function Delta({ c }: { c: ChangeRow }) {
  if (c.field === "asset") return null;
  const lists = Array.isArray(c.before) || Array.isArray(c.after);
  const a = lists ? arr(c.before).filter((x) => !arr(c.after).includes(x)) : [text(c.before as string | null)];
  const b = lists ? arr(c.after).filter((x) => !arr(c.before).includes(x)) : [text(c.after as string | null)];
  return (
    <div className="delta">
      {a.map((x) => (
        <del key={x}>
          <span className="sr">Before: </span>
          {x}
        </del>
      ))}
      {b.map((x) => (
        <ins key={x}>
          <span className="sr">After: </span>
          {x}
        </ins>
      ))}
    </div>
  );
}

export const ChangeItem = ({ c, children }: { c: ChangeRow; children: ReactNode }) => (
  <li>
    <div className="log-head">
      <span className={`mark ${c.significance}`} title={cap(c.significance)} />
      <b>{c.title}</b>
      {children}
    </div>
    <Delta c={c} />
  </li>
);

const LIMIT = 50;
const DEFAULT = "important,notable";
export function Changes() {
  useTitle("Changes");
  const f = useFilters();
  const level = f.get("level") || DEFAULT;
  const qs = new URLSearchParams({ limit: String(LIMIT), offset: String(f.offset) });
  if (level !== "all") qs.set("significance", level);
  if (f.get("q")) qs.set("q", f.get("q"));
  const q = useApi<Page<ChangeRow>>(`/changes?${qs}`, { keep: true });
  return (
    <>
      <PageHead
        title="Changes"
        sub={q.data ? `${plural(q.data.total, "change")} between scans` : "Differences between scans"}
      />
      <div className="filters">
        <Segments
          label="Significance"
          value={level}
          options={[
            ["important", "Important"],
            [DEFAULT, "Notable and up"],
            ["all", "All"],
          ]}
          onChange={(v) => f.set("level", v === DEFAULT ? null : v)}
        />
        <SearchInput label="Filter by change or hostname" value={f.get("q")} onChange={(v) => f.set("q", v || null)} />
      </div>
      <Panel flush>
        <Load q={q} rows={8}>
          {(d) => {
            if (d.items.length === 0)
              return f.get("q") ? (
                <Empty title="No changes match this filter">
                  <Button onClick={f.clear}>Clear filter</Button>
                </Empty>
              ) : (
                <Empty title="No changes recorded">
                  <p>A failed lookup is never recorded as a change.</p>
                </Empty>
              );
            const days = new Map<string, ChangeRow[]>();
            for (const c of d.items) {
              const k = new Date(c.at).toLocaleDateString("en-GB", {
                weekday: "long",
                day: "numeric",
                month: "long",
                year: "numeric",
              });
              days.set(k, [...(days.get(k) ?? []), c]);
            }
            return [...days].map(([day, items]) => (
              <section key={day}>
                <h2 className="day">{day}</h2>
                <ul className="log">
                  {items.map((c) => (
                    <ChangeItem key={c.id} c={c}>
                      <Link to={`/assets/${c.assetId}`}>
                        <Host>{c.hostname}</Host>
                      </Link>
                      <time dateTime={c.at}>
                        {new Date(c.at).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" })}
                      </time>
                    </ChangeItem>
                  ))}
                </ul>
              </section>
            ));
          }}
        </Load>
      </Panel>
      {q.data && <Pager noun="changes" total={q.data.total} limit={LIMIT} offset={f.offset} onChange={f.page} />}
    </>
  );
}
