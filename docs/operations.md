# Charon Operations

This document covers the operational behavior that matters once the proxy is running: session logs, analyzer workers, and requester correlation.

## Session Artifacts

Each client SSH connection writes one raw stdin file:

```text
<log_dir>/<safe_username>/<timestamp>_<session_id>/stdin.raw
```

When the session ends, Charon's per-session artifacts live in that session
directory (`<log_dir>/<safe_username>/<timestamp>_<session_id>/`) and are exactly:

- `stdin.raw`: raw stdin bytes.
- `stdin.commands.jsonl`: redacted commands, hashes, static rule hits, and evidence.
- `stdin.llm.summary.json`: per-session model assessment. After a failed analysis it contains `{"error":...}` until a retry succeeds.
- `stdin.requester.llm.summary.json`: cross-session requester assessment, only when a cross-session investigation ran.

There is no static `stdin.summary.json` sidecar.

Raw logs are sensitive. Treat the log directory like production secrets.

Raw stdin logging is best-effort in the forwarding path. A log write failure is recorded through normal service logging but does not stop SSH forwarding. When a session channel switches to a subsystem such as SFTP, Charon disables stdin teeing for that channel so binary subsystem traffic is not analyzed as shell commands.

## Zero-Downtime Restarts

Charon can inherit an already-bound TCP listener from a native supervisor:

```bash
CHARON_LISTENER_FD=3 charon -config /etc/charon/charon.toml
```

When `CHARON_LISTENER_FD` is set, Charon opens that descriptor with `os.NewFile` and `net.FileListener` instead of binding `[listen].address`. When it is unset, normal `listen.address` binding is unchanged.

Accepted TCP clients must complete the SSH handshake within 30 seconds. Charon clears that deadline after a successful handshake, so established SSH sessions can continue draining normally.

Supported deployment patterns:

- Native supervisors that pass the listener through an `exec.Cmd.ExtraFiles`-style inherited fd.
- systemd socket activation, or an equivalent socket-activation wrapper that exposes the inherited listener fd as `CHARON_LISTENER_FD`.
- A fronting TCP proxy or load balancer that sends new connections to the new Charon process while the old process drains existing SSH sessions.

Docker Compose does not support Charon listener fd handoff. A Compose service recreate does not pass listener file descriptors to the replacement container, and fixed host-port replacement cannot hand off already-accepted SSH sockets. Compose is still useful for the local lab, but not for native zero-downtime listener handoff.

The SQLite store enables WAL and a `busy_timeout` so overlapping old/new proxy or analyzer processes wait briefly for write locks instead of failing immediately during a drain.

## Analyzer Queue

The proxy and analyzer are separate processes.

- `charon` accepts SSH, writes raw stdin logs, extracts static command facts, and inserts rows into `analysis_jobs`.
- `charon-analyzer` claims durable jobs from SQLite, calls the configured OpenAI-compatible endpoint, writes sidecars, and persists results.

The proxy never calls the model provider and never drops a completed session because the analyzer is slow or unavailable. If analyzer workers are down, jobs stay in SQLite until workers start again.

LLM analysis is active only when `[analysis].enabled = true` and a key is present in `[analysis].api_key` or the environment variable named by `[analysis].api_key_env`. `charon-analyzer` logs why analysis is disabled and exits successfully when either condition is missing.

Default queue settings are intentionally conservative:

- `workers = 1`
- `backpressure_log_interval = "30s"`

The proxy's upstream SSH timeout is `[upstream].timeout`, default `"30s"`.

Jobs are persisted in the `analysis_jobs` table. Workers claim one ready job at a time with an indexed update-and-return lease. A job is claimable when it is queued, when a failed job reaches `next_run_at`, or when a running job's `locked_until` lease expires. Failures retry with bounded backoff until `max_attempts`, then move to `dead`.

SQLite runs with WAL mode for file-backed stores and a `busy_timeout` so multiple analyzer processes can share the same durable queue. SQLite still has one writer at a time, so increase workers deliberately and watch backlog telemetry instead of blindly cranking the knob.

Workers record `analysis_backlog` and `analysis_backlog_growing` in `analyzer_events`. A growing event includes `{"recommendation":"spin_up_another_worker"}`. Increase `workers`, scale analyzer containers, or add provider capacity when the ready-job count grows faster than it drains.

In Docker Compose, the analyzer sidecar declares `scale: ${CHARON_ANALYZER_SCALE:-1}`. Run more analyzer processes with either:

```bash
CHARON_ANALYZER_SCALE=5 docker compose --profile analysis up --build
docker compose --profile analysis up --scale analyzer=5
```

Successful session analysis updates `session_summaries` and the session `risk_level`/`confidence` fields, writes the `.llm.summary.json` sidecar, and emits a service log message named `session analysis available` with the session, scope, risk level, and summary path. Successful requester investigations update `requester_investigations.summary_json`. Sidecar files are still written for easy operator inspection.

## Model Flow

Charon uses an OpenAI-compatible chat completions API. The default endpoint is OpenRouter:

```toml
[analysis]
enabled = true
provider = "openai_compatible"
base_url = "https://openrouter.ai/api/v1"
api_key = ""
api_key_env = "CHARON_ANALYZER_API_KEY"
redact = true

[analysis.screener]
model = "qwen/qwen3.6-flash"
reasoning_effort = "low"

[analysis.investigator]
model = "openai/gpt-5.5-20260423"
reasoning_effort = "high"
```

`api_key` takes precedence when set. If it is empty, Charon reads the environment variable named by `api_key_env`; this keeps Docker-mounted config files free of secrets.

The screener receives the current session commands and static rule findings. The investigator receives redacted session summaries and facts from the requester graph, not raw transcripts.

The example investigator slug comes from OpenRouter benchmark data checked on 2026-06-28, where `openai/gpt-5.5-20260423` ranked among the strongest intelligence and agentic options. Treat model IDs as deploy-time config; OpenAI-compatible providers change catalogs faster than proxy code should change.

`provider` must be `openai_compatible`, and `redact` must remain `true`.

## Requester Correlation

Requester correlation joins sessions through both available identity candidates:

- `username`
- `public_key_fingerprint`

Those are independent join candidates. A session matches the requester graph if either value matches. This catches an operator who reuses a key across usernames or a username across keys.

The investigator is enqueued only when the trigger session's LLM risk is at or above `min_risk_for_investigation` and the requester, matched by username or public key fingerprint, has at least one other session summary within `lookback`.

## Useful SQLite Checks

Inspect backlog telemetry:

```sql
select created_at, event, queue_depth, workers, payload_json
from analyzer_events
order by created_at desc
limit 20;
```

Inspect queued and leased jobs:

```sql
select status, count(*) as jobs, min(created_at) as oldest
from analysis_jobs
group by status
order by status;
```

Inspect a requester graph by username:

```sql
select id, username, public_key_fingerprint, started_at, risk_level, summary_path
from sessions
where username = 'alice'
order by started_at desc;
```

## Benchmarks And Profiles

Benchmarks are real integration paths, not mocks. The proxy benchmarks use in-process SSH client/server handshakes and real forwarded channels. The queue benchmark uses SQLite and the same sqlc queries as production.

Queue claim scaling:

```bash
go test ./internal/analyzer -run '^$' -bench BenchmarkJobQueueClaimScaling -benchmem
```

Proxy connection and throughput benchmarks:

```bash
go test ./internal/proxy -run '^$' -bench BenchmarkProxy -benchtime=1x -benchmem
```

Generate local profiles without committing them:

```bash
go test ./internal/proxy -run '^$' -bench BenchmarkProxyUploadThroughput -benchtime=5x -cpuprofile /private/tmp/charon-proxy.cpu -memprofile /private/tmp/charon-proxy.mem
go test ./internal/analyzer -run '^$' -bench BenchmarkJobQueueClaimScaling/workers_32 -benchtime=200x -cpuprofile /private/tmp/charon-queue.cpu -memprofile /private/tmp/charon-queue.mem
go tool pprof -top /private/tmp/charon-proxy.cpu
go tool pprof -top /private/tmp/charon-queue.cpu
```

On macOS or small CI runners, persistent-connection ceilings are often capped by file descriptors, ephemeral ports, and loopback behavior before proxy code. Use `-benchtime=1x` for connection-ceiling runs and read the reported `connections` metric.
