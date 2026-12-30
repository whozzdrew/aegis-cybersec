import { Check, CircleAlert, Copy, X } from "lucide-react";
import {
  type ButtonHTMLAttributes,
  createContext,
  type ReactNode,
  useCallback,
  useContext,
  useEffect,
  useId,
  useRef,
  useState,
} from "react";
import { Link, useSearchParams } from "react-router";
import type { Criticality, Severity } from "./api";
import { cap, dateTime, relative } from "./format";

type ButtonProps = ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: "primary" | "plain" | "danger" | "ghost";
  busy?: boolean;
};
export function Button({
  variant = "plain",
  busy,
  children,
  className = "",
  disabled,
  type = "button",
  ...p
}: ButtonProps) {
  return (
    <button
      type={type}
      className={`btn ${variant} ${className}`}
      disabled={disabled || busy}
      aria-busy={busy || undefined}
      {...p}
    >
      {children}
      {busy && <span className="spinner" aria-hidden="true" />}
    </button>
  );
}

export function PageHead({
  title,
  sub,
  actions,
  back,
}: {
  title: ReactNode;
  sub?: ReactNode;
  actions?: ReactNode;
  back?: { to: string; label: string };
}) {
  return (
    <header className="page-head">
      <div>
        {back && (
          <Link className="back" to={back.to}>
            ← {back.label}
          </Link>
        )}
        <h1>{title}</h1>
        {sub && <p className="sub">{sub}</p>}
      </div>
      {actions && <div className="actions">{actions}</div>}
    </header>
  );
}

export function Panel({
  title,
  aside,
  children,
  className = "",
  flush,
}: {
  title?: ReactNode;
  aside?: ReactNode;
  children: ReactNode;
  className?: string;
  flush?: boolean;
}) {
  const id = useId();
  return (
    <section className={`panel ${flush ? "flush" : ""} ${className}`} aria-labelledby={title ? id : undefined}>
      {title && (
        <div className="panel-head">
          <h2 id={id}>{title}</h2>
          {aside}
        </div>
      )}
      {children}
    </section>
  );
}

/** Severity is carried by bar height and text as well as colour. */
export function SeverityTag({ level }: { level: Severity }) {
  const n = { critical: 4, high: 3, medium: 2, low: 1, info: 0 }[level];
  return (
    <span className={`sev ${level}`}>
      <svg width="14" height="12" viewBox="0 0 14 12" aria-hidden="true">
        {[0, 1, 2, 3].map((i) => (
          <rect
            key={i}
            x={i * 3.7}
            y={9 - i * 3}
            width="2.6"
            height={3 + i * 3}
            rx=".6"
            className={i < n ? "on" : "off"}
          />
        ))}
      </svg>
      {cap(level)}
    </span>
  );
}

const TONES: Record<string, string> = {
  verified: "ok",
  pending: "warn",
  lapsed: "bad",
  completed: "ok",
  failed: "bad",
  running: "live",
  queued: "live",
  acknowledged: "live",
  accepted: "warn",
  resolved: "ok",
  active: "ok",
  delivered: "ok",
};
export const Tag = ({ value, label }: { value: string; label?: string }) => (
  <span className={`tag ${TONES[value] ?? ""}`}>
    <i aria-hidden="true" />
    {label ?? cap(value)}
  </span>
);
export const CriticalityLabel = ({ value }: { value: Criticality }) => (
  <span className={value === "normal" || value === "low" ? "dim" : ""}>{cap(value)}</span>
);
export const Time = ({ at }: { at: string | null | undefined }) =>
  at ? (
    <time dateTime={at} title={dateTime(at)}>
      {relative(at)}
    </time>
  ) : (
    <span className="dim">Never</span>
  );
export const Host = ({ children }: { children: string }) => <span className="host">{children}</span>;

export function CopyText({ value, label }: { value: string; label: string }) {
  const [done, setDone] = useState(false);
  const toast = useToast();
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      setDone(true);
      setTimeout(() => setDone(false), 1500);
      toast(`Copied ${label}`);
    } catch {
      toast("The browser blocked copying. Select the text instead.", "bad");
    }
  };
  return (
    <div className="copy">
      <code>{value}</code>
      <button type="button" className="icon-btn" aria-label={`Copy ${label}`} onClick={copy}>
        {done ? <Check size={15} aria-hidden="true" /> : <Copy size={15} aria-hidden="true" />}
      </button>
    </div>
  );
}

export const Empty = ({ title, children }: { title: string; children?: ReactNode }) => (
  <div className="empty">
    <p className="empty-title">{title}</p>
    {children && <div>{children}</div>}
  </div>
);
export const Notice = ({ tone = "info", children }: { tone?: "info" | "warn" | "bad" | "ok"; children: ReactNode }) => (
  <div className={`notice ${tone}`} role={tone === "bad" ? "alert" : undefined}>
    <CircleAlert size={16} aria-hidden="true" />
    <div>{children}</div>
  </div>
);
export const Failure = ({ of }: { of: { error: Error | null }[] }) => {
  const e = of.find((m) => m.error)?.error;
  return e ? <Notice tone="bad">{e.message}</Notice> : null;
};

/** Every data region goes through this, so none can fail to a blank area. */
export function Load<T>({
  q,
  rows = 5,
  children,
}: {
  q: { data: T | undefined; error: Error | null; refetch: () => unknown; isFetching: boolean };
  rows?: number;
  children: (d: T) => ReactNode;
}) {
  if (q.data !== undefined) return <>{children(q.data)}</>;
  if (q.error)
    return (
      <div className="empty" role="alert">
        <p className="empty-title">This could not be loaded</p>
        <p>{q.error.message}</p>
        <Button onClick={() => q.refetch()} busy={q.isFetching}>
          Try again
        </Button>
      </div>
    );
  return (
    <div className="skeleton" role="status" aria-label="Loading">
      {Array.from({ length: rows }, (_, i) => (
        <span key={i} style={{ width: `${92 - ((i * 17) % 40)}%` }} />
      ))}
    </div>
  );
}

export function Field({
  label,
  hint,
  error,
  children,
}: {
  label: string;
  hint?: ReactNode;
  error?: string | null;
  children: (p: { id: string; "aria-describedby"?: string; "aria-invalid"?: true }) => ReactNode;
}) {
  const id = useId();
  const note = error || hint;
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      {children({
        id,
        ...(note ? { "aria-describedby": `${id}-n` } : {}),
        ...(error ? { "aria-invalid": true as const } : {}),
      })}
      {note && (
        <p id={`${id}-n`} className={error ? "field-error" : "field-hint"}>
          {note}
        </p>
      )}
    </div>
  );
}

export function Dialog({
  open,
  onClose,
  title,
  children,
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  children: ReactNode;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const id = useId();
  useEffect(() => {
    const d = ref.current;
    if (open && d && !d.open) d.showModal();
    if (!open && d?.open) d.close();
  }, [open]);
  return (
    <dialog
      ref={ref}
      aria-labelledby={id}
      onClose={onClose}
      onMouseDown={(e) => e.target === e.currentTarget && onClose()}
    >
      {open && (
        <div className="dialog">
          <div className="dialog-head">
            <h2 id={id}>{title}</h2>
            <button type="button" className="icon-btn" aria-label="Close" onClick={onClose}>
              <X size={18} aria-hidden="true" />
            </button>
          </div>
          {children}
        </div>
      )}
    </dialog>
  );
}

interface ConfirmProps {
  open: boolean;
  onClose: () => void;
  title: string;
  action: string;
  onConfirm: () => void;
  busy: boolean;
  error?: Error | null;
  typed?: string;
  children: ReactNode;
}
export function Confirm({ open, onClose, title, action, onConfirm, busy, error, typed, children }: ConfirmProps) {
  const [text, setText] = useState("");
  const close = () => {
    setText("");
    onClose();
  };
  return (
    <Dialog open={open} onClose={close} title={title}>
      <form
        className="stack"
        onSubmit={(e) => {
          e.preventDefault();
          onConfirm();
        }}
      >
        <div>{children}</div>
        {typed && (
          <Field label={`Type ${typed} to confirm`}>
            {(p) => (
              <input
                {...p}
                className="mono"
                value={text}
                onChange={(e) => setText(e.target.value)}
                autoComplete="off"
                autoCapitalize="none"
                spellCheck={false}
              />
            )}
          </Field>
        )}
        {error && <Notice tone="bad">{error.message}</Notice>}
        <div className="row end">
          <Button onClick={close}>Cancel</Button>
          <Button type="submit" variant="danger" busy={busy} disabled={!!typed && text !== typed}>
            {action}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

export function Pager({
  total,
  limit,
  offset,
  onChange,
  noun,
}: {
  total: number;
  limit: number;
  offset: number;
  onChange: (o: number) => void;
  noun: string;
}) {
  if (total <= limit && offset === 0) return null;
  const n = (x: number) => Math.min(x, total).toLocaleString("en");
  return (
    <nav className="pager" aria-label={`Pages of ${noun}`}>
      <span>
        {n(offset + 1)}–{n(offset + limit)} of {n(total)}
      </span>
      <Button disabled={offset === 0} onClick={() => onChange(Math.max(0, offset - limit))}>
        Previous
      </Button>
      <Button disabled={offset + limit >= total} onClick={() => onChange(offset + limit)}>
        Next
      </Button>
    </nav>
  );
}

export function Segments({
  label,
  value,
  options,
  onChange,
}: {
  label: string;
  value: string;
  options: [string, string][];
  onChange: (v: string) => void;
}) {
  return (
    <fieldset className="segments" aria-label={label}>
      {options.map(([v, l]) => (
        <button key={v} type="button" aria-pressed={v === value} onClick={() => onChange(v)}>
          {l}
        </button>
      ))}
    </fieldset>
  );
}

export const SearchInput = ({
  label,
  value,
  onChange,
}: {
  label: string;
  value: string;
  onChange: (v: string) => void;
}) => (
  <input
    type="search"
    aria-label={label}
    placeholder={label}
    value={value}
    onChange={(e) => onChange(e.target.value)}
    spellCheck={false}
    autoCapitalize="none"
  />
);

/** Filters live in the URL so a filtered list can be shared and survives a reload. */
export function useFilters() {
  const [sp, setSp] = useSearchParams();
  const set = (k: string, v: string | null) =>
    setSp(
      (old) => {
        const n = new URLSearchParams(old);
        if (v) n.set(k, v);
        else n.delete(k);
        if (k !== "offset") n.delete("offset");
        return n;
      },
      { replace: true },
    );
  return {
    get: (k: string) => sp.get(k) ?? "",
    set,
    offset: Number(sp.get("offset") ?? 0) || 0,
    page: (o: number) => set("offset", o ? String(o) : null),
    clear: () => setSp({}, { replace: true }),
  };
}

type Toast = { id: number; text: string; tone: "ok" | "bad" };
const ToastContext = createContext<(text: string, tone?: Toast["tone"]) => void>(() => {});
export const useToast = () => useContext(ToastContext);
export function ToastProvider({ children }: { children: ReactNode }) {
  const [items, setItems] = useState<Toast[]>([]);
  const next = useRef(0);
  const push = useCallback((text: string, tone: Toast["tone"] = "ok") => {
    const id = next.current++;
    setItems((x) => [...x.slice(-2), { id, text, tone }]);
    setTimeout(() => setItems((x) => x.filter((t) => t.id !== id)), tone === "bad" ? 7000 : 3500);
  }, []);
  return (
    <ToastContext.Provider value={push}>
      {children}
      <div className="toasts" role="status">
        {items.map((t) => (
          <div key={t.id} className={`toast ${t.tone}`}>
            {t.text}
          </div>
        ))}
      </div>
    </ToastContext.Provider>
  );
}
export function useTitle(t: string) {
  useEffect(() => {
    document.title = `${t} · Aegis`;
  }, [t]);
}
