# Charon

Charon is a Go SSH proxy that terminates client SSH, authenticates proxy users, connects to one configured upstream SSH server, forwards SSH channels, and records client input per session.

## Run Locally

```bash
go test ./...
go build ./cmd/charon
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

Use [examples/charon.analysis.toml](/Users/json/Projects/personal/Charon/examples/charon.analysis.toml) as a starting point for OpenAI-compatible analyzer deployments.

## Configuration

Main sections:

- `log_style`: optional `json` default or `text`.
- `[listen]`: proxy bind address and proxy host key path.
- `[logs]`: raw stdin session log directory.
- `[database]`: SQLite path.
- `[upstream]`: upstream host, port, username, auth, and host-key verification.
- `[[users]]`: proxy users with password, bcrypt password hash, inline public keys, or authorized key files.
- `[forwarding]`: TCP, agent, and X11 forwarding toggles.
- `[analysis]`: optional OpenAI-compatible analyzer, queue size, worker count, backpressure logging, and models.
- `[correlation]`: cross-session lookback settings.

Public-key authentication is preferred. Password auth is supported, and a password fallback after a rejected configured public key is denied.

## Design

The proxy uses `golang.org/x/crypto/ssh` directly because wrappers hide too much raw channel/request behavior for a transparent SSH proxy. It forwards session channels, PTY requests, window changes, env, shell, exec, subsystem, stderr, exit status, and optional TCP/agent/X11 forwarding when enabled.

Every SSH connection gets a raw stdin log file under:

```text
<log_dir>/<safe_username>/<timestamp>_<session_id>.stdin.raw
```

The session index is SQLite with sqlc-generated query code. Cross-session correlation joins by both `username` and `public_key_fingerprint`, then unions matches into one requester graph.

The analyzer is optional and disabled by default. Static rules run first. If enabled, a bounded worker queue sends redacted summaries to an OpenAI-compatible API, logs backpressure, and writes `.llm.summary.json` sidecars.

See [docs/operations.md](/Users/json/Projects/personal/Charon/docs/operations.md) for analyzer worker tuning, backpressure events, and requester-correlation behavior.

## Tests

Tests avoid SSH mocks. Coverage includes:

- real `x/crypto/ssh` client/server auth handshakes
- host-key pin and `known_hosts` checks
- raw log file permissions
- command extraction
- SQLite migrations and requester graph queries
- analyzer queue events and sidecar writes
- in-process full proxy exec and PTY resize forwarding

Docker/OpenSSH manual E2E:

```bash
docker compose up --build
ssh -p 2022 alice@localhost 'whoami'
```

## Security Notes

Raw stdin logs may contain passwords, tokens, private keys, database URLs, and internal topology. Charon writes logs with `0600` permissions and user directories with `0700`, but operators still need retention and access controls.

Do not use `ssh.InsecureIgnoreHostKey` outside tests. Agent, X11, and TCP forwarding expand the security surface and are config-gated.
