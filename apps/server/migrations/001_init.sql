create table users (
  id uuid primary key default gen_random_uuid(),
  email text not null unique check (email = lower(email)),
  name text not null,
  password_hash text not null,
  created_at timestamptz not null default now()
);

create table sessions (
  token_hash text primary key,
  user_id uuid not null references users on delete cascade,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null
);

create table organizations (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  paused boolean not null default false,
  created_at timestamptz not null default now()
);

create type member_role as enum ('viewer', 'analyst', 'admin', 'owner');

create table memberships (
  org_id uuid not null references organizations on delete cascade,
  user_id uuid not null references users on delete cascade,
  role member_role not null,
  created_at timestamptz not null default now(),
  primary key (org_id, user_id)
);

create table invites (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references organizations on delete cascade,
  email text not null,
  role member_role not null,
  token_hash text not null unique,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  accepted_at timestamptz
);

create table api_tokens (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references organizations on delete cascade,
  name text not null,
  prefix text not null,
  token_hash text not null unique,
  role member_role not null check (role <> 'owner'),
  -- A token never outlives its creator's membership.
  created_by uuid not null references users on delete cascade,
  created_at timestamptz not null default now(),
  expires_at timestamptz,
  last_used_at timestamptz
);

create type domain_status as enum ('pending', 'verified', 'lapsed');

create table domains (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references organizations on delete cascade,
  root text not null,
  status domain_status not null default 'pending',
  challenge text not null,
  method text check (method in ('dns', 'http')),
  -- A file on the root host proves control of that host only, so subdomains are
  -- in scope only after DNS verification.
  subdomains boolean not null default false,
  exclude text[] not null default '{}',
  max_rps real not null default 2 check (max_rps >= 0.5 and max_rps <= 10),
  interval_hours int not null default 24 check (interval_hours between 1 and 720),
  paused boolean not null default false,
  verified_at timestamptz,
  last_proof_at timestamptz,
  last_check_at timestamptz,
  last_check_detail text,
  -- Start of the current run of definite "missing" answers. Failed lookups do not touch it.
  first_missing_at timestamptz,
  next_scan_at timestamptz,
  created_at timestamptz not null default now(),
  unique (org_id, root),
  check (not subdomains or method = 'dns'),
  check (status <> 'verified' or (method is not null and last_proof_at is not null))
);

create type scan_status as enum ('queued', 'running', 'completed', 'failed', 'cancelled');

create table scans (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references organizations on delete cascade,
  domain_id uuid not null references domains on delete cascade,
  trigger text not null check (trigger in ('manual', 'scheduled', 'api')),
  requested_by text not null,
  status scan_status not null default 'queued',
  stats jsonb not null default '{}',
  error text,
  created_at timestamptz not null default now(),
  started_at timestamptz,
  heartbeat_at timestamptz,
  finished_at timestamptz
);
create unique index one_active_scan_per_domain on scans (domain_id) where status in ('queued', 'running');
create index scans_recent on scans (org_id, created_at desc);

create type asset_state as enum ('active', 'gone', 'excluded');
create type criticality as enum ('low', 'normal', 'high', 'critical');

create table assets (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references organizations on delete cascade,
  domain_id uuid not null references domains on delete cascade,
  hostname text not null,
  state asset_state not null default 'active',
  criticality criticality not null default 'normal',
  owner text not null default '',
  tags text[] not null default '{}',
  notes text not null default '',
  -- How Aegis learned about the asset: {source, detail, at}
  provenance jsonb not null,
  baseline jsonb not null default '{}',
  checks jsonb not null default '[]',
  first_seen_at timestamptz not null default now(),
  last_seen_at timestamptz,
  last_scanned_at timestamptz,
  unique (domain_id, hostname)
);
create index assets_org on assets (org_id, state);

create table observations (
  id bigint generated always as identity primary key,
  scan_id uuid not null references scans on delete cascade,
  asset_id uuid not null references assets on delete cascade,
  observed_at timestamptz not null,
  result jsonb not null
);
create index observations_asset on observations (asset_id, observed_at desc);

create table receipts (
  id bigint generated always as identity primary key,
  domain_id uuid not null references domains on delete cascade,
  scan_id uuid references scans on delete cascade, -- null for an ownership check outside a scan
  at timestamptz not null,
  proto text not null,
  host text not null,
  address text,
  port int,
  detail text not null,
  outcome text not null,
  ms int not null
);
create index receipts_scan on receipts (scan_id, id);
create index receipts_domain on receipts (domain_id, id) where scan_id is null;

create table changes (
  id bigint generated always as identity primary key,
  org_id uuid not null references organizations on delete cascade,
  asset_id uuid not null references assets on delete cascade,
  scan_id uuid references scans on delete set null,
  field text not null,
  title text not null,
  significance text not null check (significance in ('important', 'notable', 'routine')),
  before jsonb,
  after jsonb,
  at timestamptz not null default now()
);
create index changes_org on changes (org_id, at desc);
create index changes_asset on changes (asset_id, at desc);

create type severity as enum ('info', 'low', 'medium', 'high', 'critical');
create type finding_status as enum ('open', 'acknowledged', 'accepted', 'resolved');

create table findings (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references organizations on delete cascade,
  asset_id uuid not null references assets on delete cascade,
  rule_id text not null,
  title text not null,
  severity severity not null,
  status finding_status not null default 'open',
  risk int not null,
  risk_steps jsonb not null,
  evidence jsonb not null,
  regressed boolean not null default false,
  resolution text,
  accepted_until timestamptz,
  first_seen_at timestamptz not null,
  opened_at timestamptz not null,
  last_seen_at timestamptz not null,
  resolved_at timestamptz,
  last_scan_id uuid references scans on delete set null,
  -- set when the most recent scan could not re-check the condition
  unverified_reason text,
  unique (asset_id, rule_id)
);
create index findings_queue on findings (org_id, status, risk desc);

create table finding_events (
  id bigint generated always as identity primary key,
  finding_id uuid not null references findings on delete cascade,
  org_id uuid not null references organizations on delete cascade,
  scan_id uuid references scans on delete set null,
  kind text not null, -- opened, reopened, escalated, resolved, acknowledged, accepted, note
  actor text not null,
  note text not null default '',
  at timestamptz not null default now()
);
create index finding_events_finding on finding_events (finding_id, at);
create index finding_events_org on finding_events (org_id, at desc);

create table posture_history (
  org_id uuid not null references organizations on delete cascade,
  day date not null,
  posture int not null,
  open_findings int not null,
  assets int not null,
  primary key (org_id, day)
);

create table channels (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references organizations on delete cascade,
  name text not null,
  kind text not null check (kind in ('webhook', 'slack', 'email')),
  config_enc text not null,
  hint text not null,
  min_severity severity not null default 'medium',
  include_changes boolean not null default true,
  enabled boolean not null default true,
  created_at timestamptz not null default now()
);

create table deliveries (
  id uuid primary key default gen_random_uuid(),
  channel_id uuid not null references channels on delete cascade,
  org_id uuid not null references organizations on delete cascade,
  subject text not null,
  payload jsonb not null,
  status text not null default 'pending' check (status in ('pending', 'delivered', 'failed')),
  attempts int not null default 0,
  error text,
  created_at timestamptz not null default now(),
  delivered_at timestamptz
);
create index deliveries_recent on deliveries (org_id, created_at desc);

create table report_schedules (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references organizations on delete cascade,
  frequency text not null check (frequency in ('daily', 'weekly', 'monthly')),
  hour int not null check (hour between 0 and 23),
  weekday int not null default 1 check (weekday between 1 and 7),
  timezone text not null,
  recipients text[] not null default '{}',
  next_run_at timestamptz not null,
  created_at timestamptz not null default now()
);

create table reports (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references organizations on delete cascade,
  schedule_id uuid references report_schedules on delete set null,
  period_start timestamptz not null,
  period_end timestamptz not null,
  content jsonb not null,
  created_by text not null,
  created_at timestamptz not null default now()
);

create function next_report_run(freq text, hr int, wd int, tz text, after timestamptz) returns timestamptz
language sql stable as $$
  select (case when c > l then c else c + step end) at time zone tz
  from (
    select after at time zone tz as l,
      case freq
        when 'daily' then date_trunc('day', after at time zone tz)
        when 'weekly' then date_trunc('week', after at time zone tz) + make_interval(days => wd - 1)
        else date_trunc('month', after at time zone tz)
      end + make_interval(hours => hr) as c,
      case freq when 'daily' then interval '1 day' when 'weekly' then interval '7 days' else interval '1 month' end as step
  ) t
$$;

create table audit_log (
  org_id uuid not null,
  seq int not null,
  at timestamptz not null,
  actor text not null,
  action text not null,
  target text not null,
  detail jsonb not null,
  ip text,
  prev_hash text not null,
  hash text not null,
  primary key (org_id, seq)
);

create function audit_is_append_only() returns trigger language plpgsql as $$
begin
  raise exception 'audit_log is append-only';
end $$;
create trigger audit_no_rewrite before update or delete on audit_log for each row execute function audit_is_append_only();
create trigger audit_no_truncate before truncate on audit_log for each statement execute function audit_is_append_only();
