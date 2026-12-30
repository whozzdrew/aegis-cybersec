import { useDeferredValue, useState } from "react";
import { Link } from "react-router";
import { type Severity, useApi } from "./api";
import { Dialog, Host, SeverityTag, Tag } from "./ui";

interface Results {
  assets: { id: string; hostname: string; state: string }[];
  findings: { id: string; title: string; severity: Severity; hostname: string }[];
  domains: { id: string; root: string; status: string }[];
}

export const SearchDialog = ({ open, onClose }: { open: boolean; onClose: () => void }) => (
  <Dialog open={open} onClose={onClose} title="Search">
    <Body onClose={onClose} />
  </Dialog>
);

function Body({ onClose }: { onClose: () => void }) {
  const [text, setText] = useState("");
  const q = useDeferredValue(text.trim());
  const r = useApi<Results>(`/search?q=${encodeURIComponent(q)}`, { enabled: q.length > 0, keep: true });
  const d = q ? r.data : undefined;
  const none = d && d.assets.length + d.findings.length + d.domains.length === 0;
  /** Arrow keys supplement Tab. */
  const move = (e: React.KeyboardEvent<HTMLDivElement>) => {
    const step = { ArrowDown: 1, ArrowUp: -1 }[e.key];
    if (!step) return;
    e.preventDefault();
    const stops = [...e.currentTarget.querySelectorAll<HTMLElement>("input, a")];
    stops[stops.indexOf(document.activeElement as HTMLElement) + step]?.focus();
  };
  return (
    // biome-ignore lint/a11y/noStaticElementInteractions: handles arrow keys bubbling from real controls
    <div className="search" onKeyDown={move}>
      <input
        type="search"
        // biome-ignore lint/a11y/noAutofocus: the dialog was opened in order to type
        autoFocus
        aria-label="Search assets, findings and domains"
        placeholder="Hostname, finding or owner"
        value={text}
        onChange={(e) => setText(e.target.value)}
        autoComplete="off"
        autoCapitalize="none"
        spellCheck={false}
      />
      <div className="results">
        {!q && <p className="note">Type part of a hostname, a finding title or an owner.</p>}
        {r.error && q && (
          <p className="note" role="alert">
            {r.error.message}
          </p>
        )}
        {none && (
          <p className="note" role="status">
            Nothing matches “{q}”.
          </p>
        )}
        {!!d?.assets.length && (
          <>
            <h3>Assets</h3>
            {d.assets.map((a) => (
              <Link key={a.id} to={`/assets/${a.id}`} onClick={onClose}>
                <Host>{a.hostname}</Host>
                {a.state !== "active" && <Tag value={a.state} />}
              </Link>
            ))}
          </>
        )}
        {!!d?.findings.length && (
          <>
            <h3>Findings</h3>
            {d.findings.map((f) => (
              <Link key={f.id} to={`/findings/${f.id}`} onClick={onClose}>
                <span>
                  {f.title}
                  <br />
                  <Host>{f.hostname}</Host>
                </span>
                <SeverityTag level={f.severity} />
              </Link>
            ))}
          </>
        )}
        {!!d?.domains.length && (
          <>
            <h3>Domains</h3>
            {d.domains.map((x) => (
              <Link key={x.id} to={`/domains/${x.id}`} onClick={onClose}>
                <Host>{x.root}</Host>
                <Tag value={x.status} />
              </Link>
            ))}
          </>
        )}
      </div>
    </div>
  );
}
