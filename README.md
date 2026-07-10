# Charon

Charon is a Go SSH proxy that terminates client SSH, authenticates proxy users, connects to one configured upstream SSH server, forwards SSH channels, and records client input per session.

## Run Locally

```bash
go test ./...
go build ./cmd/charon
go build ./cmd/charon-analyzer
./charon -config examples/charon.toml
```

The proxy requires a TOML config path:

```bash
charon -config /etc/charon/charon.toml
```

## Docker Compose Lab

```bash
docker compose up --build
ssh -p 2022 alice@localhost
```

Lab credentials:

- Proxy: `alice` / `alice`
- Upstream: `demo` / `demo`

Ports:

- Proxy SSH: `localhost:2022`
- Upstream SSH: `localhost:2222`

Mounts:

- Config: `CHARON_CONFIG`, default `./examples/charon.toml`
- Session logs: `CHARON_LOGS`, default `./logs`
- SQLite data: `CHARON_DATA`, default `./data`

The Compose lab generates throwaway host keys inside Docker volumes. Real deployments should mount their own proxy host key and upstream `known_hosts` file.

Use [examples/charon.toml](examples/charon.toml) as the canonical config. To run analyzer workers, set:

```toml
[analysis]
enabled = true
api_key = "" # or leave empty and set the CHARON_ANALYZER_API_KEY environment variable
```

The API key is resolved with a fixed precedence: `analysis.api_key` from the config wins if set, otherwise the `CHARON_ANALYZER_API_KEY` environment variable is used. For Docker-mounted (often read-only) configs, leave `api_key` empty and inject the environment variable, for example from a `.env` file that Compose loads automatically.

The analyzer runs as a separate service gated behind the `analysis` Compose profile, so a plain `docker compose up` starts only the proxy and upstream. To include the analyzer sidecar you must pass the profile:

```bash
CHARON_ANALYZER_API_KEY=... \
docker compose --profile analysis up --build
```

Without `--profile analysis` the proxy still enqueues analysis jobs (when `analysis.enabled = true`), but no worker drains them, so the durable queue grows until an analyzer is started.

The analyzer service defaults to one container through `CHARON_ANALYZER_SCALE=1`. Raise it, or use `docker compose --profile analysis up --scale analyzer=5`, when the durable queue grows faster than workers drain it.

LLM analysis is active only when `analysis.enabled = true` and a key is present in `analysis.api_key` or the `CHARON_ANALYZER_API_KEY` environment variable.

## Smoke Test

Run the Docker Compose lab with a real OpenSSH client:

```bash
scripts/smoke.sh
```

The script builds the upstream and proxy services, authenticates as a generated `smoke` user, verifies the upstream port mapping, and checks that the raw stdin log captured `echo smoke-ok`.

## Configuration

Main sections:

- `log_style`: optional `json` default or `text`.
- `[listen]`: proxy bind address and proxy host key path.
- `[logs]`: raw stdin session log directory.
- `[database]`: SQLite path.
- `[upstream]`: upstream host, port, username, auth, host-key verification, and `timeout` (default `"30s"`).
- `[[users]]`: proxy users with bcrypt password hash, inline public keys, or authorized key files.
- `[forwarding]`: TCP, agent, and X11 forwarding toggles.
- `[analysis]`: optional OpenAI-compatible analyzer sidecar, `api_key` with `CHARON_ANALYZER_API_KEY` environment-variable fallback, worker count, backlog logging, and models.
- `[correlation]`: cross-session lookback settings.

Public-key authentication is preferred, with password as a fallback. A rejected or unoffered public key does not block a valid password: SSH clients probe every agent key before trying a password, so gating on those probe failures would lock out legitimate users without stopping an attacker (who would simply skip the key step). Password checks always run one bcrypt comparison, against a dummy hash for unknown users, so response time does not reveal whether a username exists.

Proxy user `password_hash` values are bcrypt hashes. Generate one with:

```bash
htpasswd -bnBC 10 '' 'example pw here' | cut -d: -f2
```

## Design

The proxy uses `golang.org/x/crypto/ssh` directly because wrappers hide too much raw channel/request behavior for a transparent SSH proxy. It forwards session channels, PTY requests, window changes, env, shell, exec, subsystem, stderr, exit status, and optional TCP/agent/X11 forwarding when enabled.

Every SSH connection gets a raw stdin log file under:

```text
<log_dir>/<safe_username>/<timestamp>_<session_id>/stdin.raw
```

Each session gets its own directory, so all of its artifacts group together
inside `<log_dir>/<safe_username>/<timestamp>_<session_id>/`:

- `stdin.raw`
- `stdin.commands.jsonl`
- `stdin.llm.summary.json`, containing `{"error":...}` after a failed analysis until a retry succeeds
- `stdin.requester.llm.summary.json`, only when a cross-session investigation ran

There is no static `stdin.summary.json` sidecar.

The session index is SQLite with sqlc-generated query code. Cross-session correlation joins by both `username` and `public_key_fingerprint`, then unions matches into one requester graph.

The proxy process does not call LLM providers. Static rules run when a session ends, then the proxy inserts durable jobs into SQLite when LLM analysis is active. Separate `charon-analyzer` processes claim those jobs, send redacted summaries to the configured OpenAI-compatible endpoint, write `.llm.summary.json` sidecars, and persist results back into SQLite.

The analyzer is a separate binary on purpose:

- It keeps the proxy lean. The SSH data path never waits on an LLM call, so a slow or failing provider cannot stall live sessions.
- It isolates failures. An analyzer crash or restart drops no connections, and because jobs are durable in SQLite, a restarted worker resumes where the last one stopped.
- It scales independently. Workers are stateless queue consumers, so a growing backlog is answered by adding analyzer containers, not by resizing the proxy.
- It narrows secret exposure. With the environment-variable setup, the LLM API key is injected into the analyzer container only; the proxy never holds it.

See [docs/operations.md](docs/operations.md) for analyzer worker tuning, backlog events, and requester-correlation behavior.

## Tests

Tests avoid SSH mocks. Coverage includes:

- real `x/crypto/ssh` client/server auth handshakes
- host-key pin and `known_hosts` checks
- raw log file permissions
- command extraction
- SQLite migrations and requester graph queries
- durable analyzer queue events and sidecar writes
- in-process full proxy exec and PTY resize forwarding

Benchmarks cover queue claim scaling, persistent SSH connection capacity, and proxied upload/download throughput:

```bash
go test ./internal/analyzer -run '^$' -bench BenchmarkJobQueueClaimScaling -benchmem
go test ./internal/proxy -run '^$' -bench BenchmarkProxy -benchtime=1x -benchmem
```

Docker/OpenSSH manual E2E:

```bash
docker compose up --build
ssh -p 2022 alice@localhost 'whoami'
```

## Security Notes

Raw stdin logs may contain passwords, tokens, private keys, database URLs, and internal topology. Charon writes logs with `0600` permissions and user directories with `0700`, but operators still need retention and access controls.

Do not use `ssh.InsecureIgnoreHostKey` outside tests. Agent, X11, and TCP forwarding expand the security surface and are config-gated.
