create table if not exists sessions (
  id text primary key,
  username text not null,
  auth_method text not null,
  public_key_fingerprint text,
  remote_addr text,
  upstream_addr text not null,
  started_at text not null,
  ended_at text,
  raw_log_path text not null,
  command_log_path text,
  summary_path text,
  risk_level text,
  confidence text
);

create index if not exists sessions_username_started_idx on sessions(username, started_at);
create index if not exists sessions_key_started_idx on sessions(public_key_fingerprint, started_at);

create table if not exists commands (
  id integer primary key autoincrement,
  session_id text not null references sessions(id) on delete cascade,
  ordinal integer not null,
  command_redacted text not null,
  command_hash text not null,
  started_at text,
  rule_risk_level text,
  categories_json text not null,
  attack_techniques_json text not null,
  evidence_json text not null,
  unique(session_id, ordinal)
);

create index if not exists commands_session_idx on commands(session_id, ordinal);

create table if not exists session_summaries (
  session_id text primary key references sessions(id) on delete cascade,
  summary_json text not null,
  facts_json text not null,
  created_at text not null
);

create table if not exists requester_investigations (
  id text primary key,
  join_username text,
  join_public_key_fingerprint text,
  lookback_start text not null,
  lookback_end text not null,
  source_session_ids_json text not null,
  summary_json text not null,
  created_at text not null
);

create index if not exists requester_investigations_username_idx on requester_investigations(join_username, created_at);
create index if not exists requester_investigations_key_idx on requester_investigations(join_public_key_fingerprint, created_at);

create table if not exists analyzer_events (
  id integer primary key autoincrement,
  session_id text,
  event text not null,
  queue_depth integer,
  queue_size integer,
  workers integer,
  payload_json text not null,
  created_at text not null
);

create index if not exists analyzer_events_created_idx on analyzer_events(created_at);

create table if not exists analysis_jobs (
  id text primary key,
  scope text not null,
  session_id text not null,
  request_json text not null,
  status text not null,
  attempts integer not null default 0,
  max_attempts integer not null,
  next_run_at text not null,
  locked_by text,
  locked_until text,
  last_error text,
  created_at text not null,
  updated_at text not null,
  completed_at text,
  check(status in ('queued', 'running', 'failed', 'dead', 'succeeded'))
);

create index if not exists analysis_jobs_ready_idx
on analysis_jobs(status, next_run_at, created_at);

create index if not exists analysis_jobs_locked_idx
on analysis_jobs(status, locked_until);
