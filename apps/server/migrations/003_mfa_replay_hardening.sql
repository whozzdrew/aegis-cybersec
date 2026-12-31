alter table users
  add column if not exists totp_pending_enc text,
  add column if not exists totp_last_step bigint;
