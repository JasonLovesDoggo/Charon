-- name: CreateSession :exec
insert into sessions (
  id, username, auth_method, public_key_fingerprint, remote_addr, upstream_addr,
  started_at, raw_log_path, risk_level, confidence
) values (
  ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
);

-- name: EndSession :exec
update sessions
set ended_at = ?, command_log_path = ?, summary_path = ?, risk_level = ?, confidence = ?
where id = ?;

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

-- name: ListSessionsByPublicKeyFingerprint :many
select * from sessions
where public_key_fingerprint = ? and started_at >= ?
order by started_at desc
limit ?;

-- name: ListCorrelationCandidates :many
select distinct s.*
from sessions s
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
);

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
