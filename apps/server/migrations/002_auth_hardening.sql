alter table users
  add column totp_secret_enc text,
  add column totp_enabled boolean not null default false,
  add column totp_recovery_hashes text[] not null default '{}';

create table password_resets (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references users on delete cascade,
  token_hash text not null unique,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  used_at timestamptz
);
create index password_resets_user on password_resets (user_id, created_at desc);
