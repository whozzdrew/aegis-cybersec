import { useEffect, useId, useRef, useState } from "react";
import { Link } from "react-router";
import { LEVELS, type Severity } from "./api";
import { cap, date, daysUntil, issuerName, plural } from "./format";

function useWidth() {
  const ref = useRef<HTMLDivElement>(null);
  const [w, setW] = useState(0);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const o = new ResizeObserver(([e]) => setW(Math.floor(e?.contentRect.width ?? 0)));
    o.observe(el);
    return () => o.disconnect();
  }, []);
  return [ref, w] as const;
}

/** Health band for a 0–100 posture score. */
export const band = (v: number) => (v >= 80 ? "good" : v >= 55 ? "fair" : v >= 35 ? "poor" : "bad");
export const BAND_LABEL: Record<string, string> = { good: "Strong", fair: "Fair", poor: "Needs work", bad: "At risk" };

/** Findings by severity as plain horizontal bars — the quickest read of where risk sits. */
export function SeverityBars({ severity }: { severity: Partial<Record<Severity, number>> }) {
  const rows = LEVELS.map((s) => ({ s, n: severity[s] ?? 0 }));
  const max = Math.max(1, ...rows.map((r) => r.n));
  const total = rows.reduce((n, r) => n + r.n, 0);
  return (
    <ul className="sevbars">
      {rows.map(({ s, n }) => (
        <li key={s}>
          <Link to={`/findings?severity=${s}`} aria-label={`${n} ${s} findings`}>
            <span className="sb-label">{cap(s)}</span>
            <span className="sb-track">
              <i className={`sb-fill ${s}`} style={{ width: `${n === 0 ? 0 : Math.max(3, (n / max) * 100)}%` }} />
            </span>
            <b className="sb-n">{n}</b>
            <span className="sb-pct">{total ? Math.round((n / total) * 100) : 0}%</span>
          </Link>
        </li>
      ))}
    </ul>
  );
}

export interface TrendPoint {
  day: string;
  posture: number;
  openFindings: number;
  assets: number;
}

/** Posture on a fixed 0–100 scale. A clean line with a light fill; points sit at their real dates. */
export function Trend({ points }: { points: TrendPoint[] }) {
  const [ref, w] = useWidth();
  const id = useId();
  const [at, setAt] = useState<number | null>(null);
  const H = 200;
  const pad = { l: 28, r: 14, t: 14, b: 26 };
  const t = points.map((p) => Date.parse(p.day));
  const t0 = t[0] ?? 0;
  const span = Math.max(1, (t.at(-1) ?? 1) - t0);
  const x = (i: number) => pad.l + (((t[i] ?? 0) - t0) / span) * (w - pad.l - pad.r);
  const y = (v: number) => pad.t + (1 - v / 100) * (H - pad.t - pad.b);
  const line = points.map((p, i) => `${i ? "L" : "M"}${x(i).toFixed(1)} ${y(p.posture).toFixed(1)}`).join("");
  const area = `${line}L${x(points.length - 1).toFixed(1)} ${H - pad.b}L${x(0).toFixed(1)} ${H - pad.b}Z`;
  const short = (d = "") =>
    new Date(d).toLocaleDateString("en-GB", { day: "numeric", month: "short", timeZone: "UTC" });
  const nearest = (px: number) =>
    points.reduce((best, _, i) => (Math.abs(x(i) - px) < Math.abs(x(best) - px) ? i : best), 0);
  const [first, last] = [points[0], points.at(-1)];
  const sel = at === null ? null : points[at];
  return (
    <div className="chart" ref={ref}>
      {w > 0 && (
        <svg
          width={w}
          height={H}
          role="img"
          // biome-ignore lint/a11y/noNoninteractiveTabindex: arrow keys read the values, as the label says
          tabIndex={0}
          aria-label={`Posture went from ${first?.posture} on ${short(first?.day)} to ${last?.posture} on ${short(last?.day)}. Use the arrow keys to read each day.`}
          onPointerMove={(e) => setAt(nearest(e.clientX - e.currentTarget.getBoundingClientRect().left))}
          onPointerLeave={() => setAt(null)}
          onBlur={() => setAt(null)}
          onKeyDown={(e) => {
            const d = { ArrowLeft: -1, ArrowRight: 1 }[e.key];
            if (d) {
              e.preventDefault();
              setAt((i) => Math.max(0, Math.min(points.length - 1, (i ?? points.length - 1) + d)));
            }
          }}
        >
          <defs>
            <linearGradient id={id} x1="0" y1="0" x2="0" y2="1">
              <stop offset="0" className="area0" />
              <stop offset="1" className="area1" />
            </linearGradient>
          </defs>
          {[0, 50, 100].map((v) => (
            <g key={v}>
              <line x1={pad.l} x2={w - pad.r} y1={y(v)} y2={y(v)} className="grid" />
              <text x={pad.l - 8} y={y(v) + 4} textAnchor="end">
                {v}
              </text>
            </g>
          ))}
          <text x={pad.l} y={H - 6}>
            {short(first?.day)}
          </text>
          <text x={w - pad.r} y={H - 6} textAnchor="end">
            {short(last?.day)}
          </text>
          <path d={area} fill={`url(#${id})`} className="area" />
          <path d={line} className="line" />
          {points.length < 15 &&
            points.map((p, i) => <circle key={p.day} cx={x(i)} cy={y(p.posture)} r="2.5" className="dot" />)}
          {at !== null && sel && (
            <g>
              <line x1={x(at)} x2={x(at)} y1={pad.t} y2={H - pad.b} className="cross" />
              <circle cx={x(at)} cy={y(sel.posture)} r="4.5" className="dot ring" />
            </g>
          )}
        </svg>
      )}
      {at !== null && sel && (
        <div className="tip" role="status" style={{ left: Math.max(0, Math.min(x(at) + 10, w - 190)), top: 4 }}>
          <b>{sel.posture}</b> on {short(sel.day)}
          <br />
          <span className="dim">
            {plural(sel.openFindings, "unresolved finding")}, {plural(sel.assets, "asset")}
          </span>
        </div>
      )}
    </div>
  );
}

export interface CertPoint {
  id: string;
  hostname: string;
  expires: string;
  issuer: string | null;
}

/**
 * Every certificate placed on the day it runs out. Expired ones sit left of
 * today. Anything beyond 90 days is counted, not drawn, to keep the near term legible.
 */
export function CertificateHorizon({ certs }: { certs: CertPoint[] }) {
  const [ref, w] = useWidth();
  const [at, setAt] = useState<string | null>(null);
  const [left, right, STEP, MAX] = [64, 24, 13, 8];
  const x = (d: number) => left + (d / 90) * (w - left - right);
  const drawn = certs.map((c) => ({ ...c, days: daysUntil(c.expires) })).filter((c) => c.days <= 90);
  const later = certs.length - drawn.length;
  const heights = new Map<number, number>();
  const dots = drawn.map((c) => {
    const col = c.days < 0 ? -1 : Math.round(x(c.days) / STEP);
    const level = heights.get(col) ?? 0;
    heights.set(col, level + 1);
    return { ...c, px: c.days < 0 ? 22 : col * STEP, level };
  });
  const hidden = dots.filter((d) => d.level >= MAX).length;
  const base = Math.min(MAX, Math.max(2, ...heights.values())) * STEP + 14;
  const tone = (d: number) => (d <= 7 ? "high" : d <= 14 ? "medium" : d <= 30 ? "low" : "");
  const sel = dots.find((d) => d.id === at);
  return (
    <div>
      <div className="chart" ref={ref} style={{ height: base + 28 }}>
        {w > 0 && (
          <>
            <svg width={w} height={base + 28} aria-hidden="true">
              <line x1={2} x2={42} y1={base} y2={base} className="axis" />
              <text x={22} y={base + 20} textAnchor="middle">
                Expired
              </text>
              <line x1={left} x2={w - right} y1={base} y2={base} className="axis" />
              {[0, 7, 14, 30, 60, 90]
                .filter((d) => w > 560 || (d !== 7 && d !== 14))
                .map((d) => (
                  <g key={d}>
                    <line x1={x(d)} x2={x(d)} y1={base - 4} y2={base + 4} className="axis" />
                    <text x={x(d)} y={base + 20} textAnchor="middle">
                      {d === 0 ? "Today" : `${d} days`}
                    </text>
                  </g>
                ))}
            </svg>
            {dots
              .filter((d) => d.level < MAX)
              .map((d) => (
                <Link
                  key={d.id}
                  to={`/assets/${d.id}`}
                  className={`cert ${tone(d.days)}`}
                  style={{ left: d.px - 12, top: base - 19 - d.level * STEP }}
                  aria-label={`${d.hostname}, ${d.days < 0 ? "expired" : "expires"} ${date(d.expires)}`}
                  onPointerEnter={() => setAt(d.id)}
                  onPointerLeave={() => setAt(null)}
                  onFocus={() => setAt(d.id)}
                  onBlur={() => setAt(null)}
                >
                  <i />
                </Link>
              ))}
            {sel && (
              <div className="tip" style={{ left: Math.max(0, Math.min(sel.px + 14, w - 230)), top: 0 }}>
                <span className="host">{sel.hostname}</span>
                <br />
                <span className="dim">
                  {sel.days < 0 ? `Expired ${plural(-sel.days, "day")} ago` : `Expires in ${plural(sel.days, "day")}`}
                  {sel.issuer ? `, ${issuerName(sel.issuer)}` : ""}
                </span>
              </div>
            )}
          </>
        )}
      </div>
      <p className="note">
        {[
          drawn.length === 0 && "No certificate expires in the next 90 days.",
          later > 0 && `${plural(later, "certificate")} valid for more than 90 days.`,
          hidden > 0 && `${hidden} more not drawn.`,
        ]
          .filter(Boolean)
          .join(" ")}
      </p>
    </div>
  );
}
