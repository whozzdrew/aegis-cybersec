import { useEffect, useId, useRef, useState } from "react";
import { Link } from "react-router";
import { LEVELS, type Severity } from "./api";
import { cap, daysUntil, plural } from "./format";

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

const CERT_BUCKETS: { label: string; tone: string; test: (d: number) => boolean }[] = [
  { label: "Expired", tone: "critical", test: (d) => d < 0 },
  { label: "≤ 7 days", tone: "high", test: (d) => d >= 0 && d <= 7 },
  { label: "8–14 days", tone: "medium", test: (d) => d > 7 && d <= 14 },
  { label: "15–30 days", tone: "low", test: (d) => d > 14 && d <= 30 },
  { label: "31–60 days", tone: "info", test: (d) => d > 30 && d <= 60 },
  { label: "61–90 days", tone: "info", test: (d) => d > 60 && d <= 90 },
  { label: "90+ days", tone: "info", test: (d) => d > 90 },
];

/**
 * Certificates grouped by how soon they expire. Same bar language as
 * severity findings, so the dashboard reads as one system — and buckets
 * stay legible however clustered the real expiry dates are.
 */
export function CertificateHorizon({ certs }: { certs: CertPoint[] }) {
  const days = certs.map((c) => daysUntil(c.expires));
  const rows = CERT_BUCKETS.map((b) => ({ ...b, n: days.filter(b.test).length }));
  const max = Math.max(1, ...rows.map((r) => r.n));
  const total = certs.length;
  return (
    <div>
      <ul className="sevbars">
        {rows.map((r) => (
          <li key={r.label}>
            <Link to="/assets" aria-label={`${plural(r.n, "certificate")} ${r.label.toLowerCase()}`}>
              <span className="sb-label">{r.label}</span>
              <span className="sb-track">
                <i
                  className={`sb-fill ${r.tone}`}
                  style={{ width: `${r.n === 0 ? 0 : Math.max(3, (r.n / max) * 100)}%` }}
                />
              </span>
              <b className="sb-n">{r.n}</b>
              <span className="sb-pct">{total ? Math.round((r.n / total) * 100) : 0}%</span>
            </Link>
          </li>
        ))}
      </ul>
      <p className="note">
        {total ? `${plural(total, "certificate")} tracked across monitored assets.` : "No certificates observed yet."}
      </p>
    </div>
  );
}
