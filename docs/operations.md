# Charon Operations

This document covers the operational behavior that matters once the proxy is running: session logs, analyzer workers, and requester correlation.

## Session Artifacts

Each client SSH connection writes one raw stdin file:

```text
<log_dir>/<safe_username>/<timestamp>_<session_id>.stdin.raw
```

When the session ends, Charon writes sidecars next to the raw log:

- `<session>.commands.jsonl`: redacted commands, hashes, static rule hits, and evidence.
- `<session>.summary.json`: deterministic static-analysis summary.
- `<session>.llm.summary.json`: optional per-session model assessment.
- `<session>.requester.llm.summary.json`: optional cross-session requester assessment.

Raw logs are sensitive. Treat the log directory like production secrets.

## Analyzer Queue

The analyzer is disabled unless `[analysis].enabled = true` and the configured API key environment variable is present.

Default queue settings are intentionally conservative:

- `workers = 1`
- `queue_size = 32`
- `queue_full_policy = "drop_and_log"`
- `backpressure_log_interval = "30s"`

If the queue is full when a session finishes, Charon records `analysis_skipped_queue_full` in `analyzer_events`. If the queue remains full on a monitoring tick, it records `analysis_backpressure` with `{"recommendation":"increase_workers"}`.

Increase `workers` when sustained backpressure is expected and the provider rate limit allows it. Increase `queue_size` when bursts are common but average throughput is fine.

## Model Flow

Charon uses an OpenAI-compatible chat completions API. The default endpoint is OpenRouter:

```toml
[analysis]
base_url = "https://openrouter.ai/api/v1"
api_key_env = "CHARON_ANALYZER_API_KEY"

[analysis.screener]
model = "qwen/qwen3.6-flash"
reasoning_effort = "low"
run_on = "every_session"

[analysis.investigator]
model = "openai/gpt-5.5-20260423"
reasoning_effort = "high"
run_on = "high_risk_or_clustered"
```

The screener receives the current session commands and static rule findings. The investigator receives redacted session summaries and facts from the requester graph, not raw transcripts.

The example investigator slug comes from OpenRouter benchmark data checked on 2026-06-28, where `openai/gpt-5.5-20260423` ranked among the strongest intelligence and agentic options. Treat model IDs as deploy-time config; OpenAI-compatible providers change catalogs faster than proxy code should change.

## Requester Correlation

Requester correlation joins sessions through both available identity candidates:

- `username`
- `public_key_fingerprint`

Those are independent join candidates. A session matches the requester graph if either value matches. This catches an operator who reuses a key across usernames or a username across keys.

The investigator runs when a requester graph has more than one summary in the lookback window, or when a single session meets `min_risk_for_investigation`.

## Useful SQLite Checks

Inspect backpressure:

```sql
select created_at, event, queue_depth, queue_size, workers, payload_json
from analyzer_events
order by created_at desc
limit 20;
```

Inspect a requester graph by username:

```sql
select id, username, public_key_fingerprint, started_at, risk_level, summary_path
from sessions
where username = 'alice'
order by started_at desc;
```
