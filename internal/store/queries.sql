-- name: CreateSession :exec
insert into sessions (
  id, username, auth_method, public_key_fingerprint, remote_addr, upstream_addr,
  started_at, raw_log_path, risk_level
) values (
  ?, ?, ?, ?, ?, ?, ?, ?, ?
);

-- name: EndSession :exec
update sessions
set ended_at = ?, command_log_path = ?, risk_level = ?
where id = ?;

-- name: UpdateSessionAnalysis :exec
update sessions
set
  risk_level = case
    when (
      case sqlc.arg(risk_level)
        when 'none' then 1
        when 'low' then 2
        when 'medium' then 3
        when 'high' then 4
        when 'critical' then 5
        else 0
      end
    ) > (
      case risk_level
        when 'none' then 1
        when 'low' then 2
        when 'medium' then 3
        when 'high' then 4
        when 'critical' then 5
        else 0
      end
    )
    then sqlc.arg(risk_level)
    else risk_level
  end,
  confidence = sqlc.arg(confidence),
  summary_path = sqlc.arg(summary_path)
where id = sqlc.arg(id);

-- name: GetSession :one
select * from sessions
where id = ?;

-- name: InsertCommand :exec
insert into commands (
  session_id, ordinal, command_redacted, command_hash, started_at,
  rule_risk_level, categories_json, attack_techniques_json, evidence_json
) values (
  ?, ?, ?, ?, ?, ?, ?, ?, ?
);

-- name: ListSessionCommands :many
select * from commands
where session_id = ?
order by ordinal;

-- name: UpsertSessionSummary :exec
insert into session_summaries (
  session_id, summary_json, facts_json, created_at
) values (
  ?, ?, ?, ?
)
on conflict(session_id) do update set
  summary_json = excluded.summary_json,
  facts_json = excluded.facts_json,
  created_at = excluded.created_at;

-- name: ListSessionsByUsername :many
select * from sessions
where username = ? and started_at >= ?
order by started_at desc
limit ?;

-- name: ListCorrelationSummaries :many
select
  s.id as session_id,
  s.username,
  s.public_key_fingerprint,
  s.started_at,
  s.risk_level,
  ss.summary_json,
  ss.facts_json,
  ss.created_at as summary_created_at
from sessions s
join session_summaries ss on ss.session_id = s.id
where s.started_at >= sqlc.arg(lookback_start)
  and (
    s.username = sqlc.arg(username)
    or (
      sqlc.arg(public_key_fingerprint) != ''
      and s.public_key_fingerprint = sqlc.arg(public_key_fingerprint)
    )
  )
order by s.started_at desc
limit sqlc.arg(row_limit);

-- name: InsertRequesterInvestigation :exec
insert into requester_investigations (
  id, join_username, join_public_key_fingerprint, lookback_start, lookback_end,
  source_session_ids_json, summary_json, created_at
) values (
  ?, ?, ?, ?, ?, ?, ?, ?
)
on conflict(id) do nothing;

-- name: InsertRequesterInvestigationAnalysisJob :exec
insert into analysis_jobs (
  id, scope, session_id, request_json, status, attempts, max_attempts,
  next_run_at, locked_by, locked_until, last_error, created_at, updated_at, completed_at
) values (
  ?, ?, ?, ?, 'queued', 0, ?, ?, null, null, null, ?, ?, null
)
on conflict(id) do nothing;

-- name: UpdateRequesterInvestigationSummary :exec
update requester_investigations
set summary_json = ?
where id = ?;

-- name: GetRequesterInvestigationSummary :one
select summary_json from requester_investigations
where id = ?;

-- name: InsertAnalyzerEvent :exec
insert into analyzer_events (
  session_id, event, queue_depth, queue_size, workers, payload_json, created_at
) values (
  ?, ?, ?, ?, ?, ?, ?
);

-- name: ListAnalyzerEvents :many
select * from analyzer_events
order by created_at desc, id desc
limit ?;

-- name: InsertAnalysisJob :exec
insert into analysis_jobs (
  id, scope, session_id, request_json, status, attempts, max_attempts,
  next_run_at, locked_by, locked_until, last_error, created_at, updated_at, completed_at
) values (
  ?, ?, ?, ?, 'queued', 0, ?, ?, null, null, null, ?, ?, null
);

-- name: GetAnalysisJob :one
select * from analysis_jobs
where id = ?;

-- name: CountAnalysisJobsByScope :one
select count(*) from analysis_jobs
where scope = ?;

-- name: ClaimAnalysisJob :one
update analysis_jobs
set
  status = 'running',
  attempts = attempts + 1,
  locked_by = sqlc.arg(worker_id),
  locked_until = sqlc.arg(locked_until),
  updated_at = sqlc.arg(updated_at)
where id = (
  select id
  from analysis_jobs
  where (
    status = 'queued'
    and analysis_jobs.next_run_at <= sqlc.arg(claim_now)
  ) or (
    status = 'failed'
    and analysis_jobs.next_run_at <= sqlc.arg(claim_now)
    and attempts < max_attempts
  ) or (
    status = 'running'
    and locked_until <= sqlc.arg(claim_now)
  )
  order by analysis_jobs.next_run_at, created_at
  limit 1
)
returning *;

-- name: CompleteAnalysisJob :exec
update analysis_jobs
set
  status = 'succeeded',
  locked_by = null,
  locked_until = null,
  last_error = null,
  completed_at = ?,
  updated_at = ?
where id = ?;

-- name: FailAnalysisJob :exec
update analysis_jobs
set
  status = case when attempts >= max_attempts then 'dead' else 'failed' end,
  locked_by = null,
  locked_until = null,
  last_error = ?,
  next_run_at = ?,
  updated_at = ?
where id = ?;

-- name: GetAnalysisBacklogStats :one
select
  count(*) as ready_count,
  cast(coalesce(min(created_at), '') as text) as oldest_ready_at
from analysis_jobs
where status in ('queued', 'failed')
  and next_run_at <= ?;
