import { useQuery } from "@tanstack/react-query";
import {
  Activity,
  Check,
  ChevronsUpDown,
  FileText,
  Globe,
  LayoutGrid,
  ListChecks,
  LogOut,
  Menu,
  Radar,
  Search,
  Server,
  Settings,
  ShieldAlert,
} from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { Navigate, NavLink, Outlet, Route, Routes, useLocation } from "react-router";
import { ApiError, api, type Me, OrgContext, type ScanRow, useApi, useOrg } from "./api";
import { AssetPage } from "./pages/asset";
import { Assets } from "./pages/assets";
import { ForgotPassword, InvitePage, Login, ResetPassword, Setup } from "./pages/auth";
import { Changes } from "./pages/changes";
import { DomainPage } from "./pages/domain";
import { Domains } from "./pages/domains";
import { FindingPage } from "./pages/finding";
import { Findings } from "./pages/findings";
import { Overview } from "./pages/overview";
import { ReportPage, Reports } from "./pages/reports";
import { ScanPage, Scans } from "./pages/scans";
import { SettingsPage } from "./pages/settings";
import { TriagePage } from "./pages/triage";
import { SearchDialog } from "./search";
import { Button, Empty } from "./ui";

export function App() {
  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route path="/forgot-password" element={<ForgotPassword />} />
      <Route path="/reset-password/:token" element={<ResetPassword />} />
      <Route path="/setup" element={<Setup />} />
      <Route path="/invite/:token" element={<InvitePage />} />
      <Route element={<Shell />}>
        <Route index element={<Overview />} />
        <Route path="triage" element={<TriagePage />} />
        <Route path="findings" element={<Findings />} />
        <Route path="findings/:id" element={<FindingPage />} />
        <Route path="assets" element={<Assets />} />
        <Route path="assets/:id" element={<AssetPage />} />
        <Route path="changes" element={<Changes />} />
        <Route path="domains" element={<Domains />} />
        <Route path="domains/:id" element={<DomainPage />} />
        <Route path="scans" element={<Scans />} />
        <Route path="scans/:id" element={<ScanPage />} />
        <Route path="reports" element={<Reports />} />
        <Route path="reports/:id" element={<ReportPage />} />
        <Route path="settings/:tab?" element={<SettingsPage />} />
        <Route
          path="*"
          element={
            <Empty title="Page not found">
              <p>The address may be mistyped, or the item was removed.</p>
            </Empty>
          }
        />
      </Route>
    </Routes>
  );
}

const NAV = [
  ["/", "Overview", LayoutGrid],
  ["/triage", "Priorities", ListChecks],
  ["/findings", "Findings", ShieldAlert],
  ["/assets", "Assets", Server],
  ["/changes", "Changes", Activity],
  ["/domains", "Domains", Globe],
  ["/scans", "Scans", Radar],
  ["/reports", "Reports", FileText],
  ["/settings", "Settings", Settings],
] as const;

const stored = () => {
  try {
    return localStorage.getItem("aegis.org");
  } catch {
    return null;
  }
};

function Shell() {
  const me = useQuery<Me>({ queryKey: ["me"], queryFn: () => api("/me") });
  const signedOut = me.error instanceof ApiError && me.error.status === 401;
  const status = useQuery<{ needsSetup: boolean }>({
    queryKey: ["status"],
    queryFn: () => api("/status"),
    enabled: signedOut,
  });
  const [chosen, setChosen] = useState(stored);
  const [menu, setMenu] = useState(false);
  const [search, setSearch] = useState(false);
  const loc = useLocation();
  const main = useRef<HTMLElement>(null);
  const first = useRef(true);

  useEffect(() => {
    const f = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setSearch(true);
      }
    };
    addEventListener("keydown", f);
    return () => removeEventListener("keydown", f);
  }, []);
  // A route change in a single-page app has to move focus and scroll itself.
  useEffect(() => {
    setMenu(false);
    if (first.current) {
      first.current = false;
      return;
    }
    main.current?.focus({ preventScroll: true });
    scrollTo(0, 0);
  }, [loc.pathname]);

  if (signedOut)
    return status.isPending ? null : (
      <Navigate
        to={status.data?.needsSetup ? "/setup" : "/login"}
        state={{ from: loc.pathname + loc.search }}
        replace
      />
    );
  if (me.error)
    return (
      <div className="center">
        <Empty title="Aegis is not responding">
          <p>{me.error.message}</p>
          <Button onClick={() => me.refetch()} busy={me.isFetching}>
            Try again
          </Button>
        </Empty>
      </div>
    );
  if (!me.data) return null;
  const org = me.data.organizations.find((o) => o.id === chosen) ?? me.data.organizations[0];
  if (!org)
    return (
      <div className="center">
        <Empty title="You are not a member of any organization">
          <p>Ask an administrator for an invitation.</p>
        </Empty>
      </div>
    );
  const switchTo = (id: string) => {
    setChosen(id);
    try {
      localStorage.setItem("aegis.org", id);
    } catch {
      /* private browsing */
    }
  };

  return (
    <OrgContext.Provider value={{ org, me: me.data, switchTo }}>
      <a className="skip" href="#main">
        Skip to content
      </a>
      <div className={`shell ${menu ? "menu-open" : ""}`}>
        <aside className="side" id="side">
          <div className="brand">
            <img src="/logo.svg" alt="" width="26" height="29" />
            <span>Aegis</span>
          </div>
          <OrgSwitcher />
          <nav aria-label="Main">
            {NAV.map(([to, label, Icon]) => (
              <NavLink key={to} to={to} end={to === "/"}>
                <Icon size={17} strokeWidth={1.75} aria-hidden="true" />
                {label}
              </NavLink>
            ))}
          </nav>
          <Account />
        </aside>
        {menu && <button type="button" className="scrim" aria-label="Close menu" onClick={() => setMenu(false)} />}
        <div className="body">
          <div className="topbar">
            <button
              type="button"
              className="icon-btn menu-btn"
              aria-label="Menu"
              aria-expanded={menu}
              aria-controls="side"
              onClick={() => setMenu(!menu)}
            >
              <Menu size={20} aria-hidden="true" />
            </button>
            <button type="button" className="search-btn" onClick={() => setSearch(true)}>
              <Search size={15} aria-hidden="true" />
              <span>Search assets, findings, domains</span>
              <kbd>{/Mac|iP/.test(navigator.platform) ? "⌘K" : "Ctrl K"}</kbd>
            </button>
            <ScanPulse />
          </div>
          {org.paused && (
            <div className="banner">Scanning is paused for {org.name}. An administrator can resume it in Settings.</div>
          )}
          <main id="main" ref={main} tabIndex={-1} key={org.id}>
            <Outlet />
          </main>
        </div>
      </div>
      <SearchDialog open={search} onClose={() => setSearch(false)} />
    </OrgContext.Provider>
  );
}

function OrgSwitcher() {
  const { org, me, switchTo } = useOrg();
  const ref = useRef<HTMLDetailsElement>(null);
  const close = () => ref.current?.removeAttribute("open");
  if (me.organizations.length === 1)
    return (
      <div className="org">
        <span>{org.name}</span>
      </div>
    );
  return (
    <details
      className="org-menu"
      ref={ref}
      onBlur={(e) => !e.currentTarget.contains(e.relatedTarget) && close()}
      onKeyDown={(e) => e.key === "Escape" && close()}
    >
      <summary className="org" aria-label={`Organization: ${org.name}. Switch`}>
        <span>{org.name}</span>
        <ChevronsUpDown size={14} aria-hidden="true" />
      </summary>
      <ul>
        {me.organizations.map((o) => (
          <li key={o.id}>
            <button
              type="button"
              aria-current={o.id === org.id || undefined}
              onClick={() => {
                switchTo(o.id);
                close();
              }}
            >
              <span>{o.name}</span>
              {o.id === org.id && <Check size={14} aria-hidden="true" />}
            </button>
          </li>
        ))}
      </ul>
    </details>
  );
}

function Account() {
  const { me } = useOrg();
  const signOut = async () => {
    await api("/auth/logout", { method: "POST", body: {} }).catch(() => {});
    location.assign("/login");
  };
  return (
    <div className="account">
      <div>
        <b>{me.user.name}</b>
        <span>{me.user.email}</span>
      </div>
      <button type="button" className="icon-btn" aria-label="Sign out" title="Sign out" onClick={signOut}>
        <LogOut size={16} aria-hidden="true" />
      </button>
    </div>
  );
}

/** Live progress of whatever is scanning now. Counts come from the worker, not a timer. */
function ScanPulse() {
  const { data } = useApi<{ activeScans: ScanRow[] }>("/overview", {
    refetchInterval: (q) => (q.state.data?.activeScans.length ? 2000 : 30_000),
  });
  const s = data?.activeScans[0];
  if (!s) return null;
  return (
    <NavLink to={`/scans/${s.id}`} className="pulse">
      <i aria-hidden="true" />
      <span>
        {s.status === "queued" ? "Queued" : "Scanning"} <b>{s.root}</b>
        {s.stats.total ? ` ${s.stats.probed ?? 0}/${s.stats.total}` : ""}
      </span>
    </NavLink>
  );
}
