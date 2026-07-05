#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

workdir=""
compose_started=0

cleanup() {
  local status=$?
  trap - EXIT
  if [[ "$compose_started" -eq 1 ]]; then
    docker compose down -v >/dev/null 2>&1 || true
  fi
  if [[ -n "$workdir" ]]; then
    rm -rf "$workdir"
  fi
  if [[ "$status" -eq 0 ]]; then
    echo "PASS smoke"
  else
    echo "FAIL smoke"
  fi
  exit "$status"
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

command -v docker >/dev/null 2>&1 || fail "docker is not installed or not on PATH"
docker compose version >/dev/null 2>&1 || fail "docker compose is unavailable"
command -v ssh-keygen >/dev/null 2>&1 || fail "ssh-keygen is not installed or not on PATH"
command -v ssh >/dev/null 2>&1 || fail "ssh is not installed or not on PATH"
command -v nc >/dev/null 2>&1 || fail "nc is not installed or not on PATH"

wait_port() {
  local host=$1
  local port=$2
  local label=$3
  local timeout_seconds=$4
  local deadline=$((SECONDS + timeout_seconds))

  while ! nc -z "$host" "$port" >/dev/null 2>&1; do
    if ((SECONDS >= deadline)); then
      fail "timed out waiting for $label at $host:$port"
    fi
    sleep 1
  done
}

wait_for_raw_log() {
  local logs_dir=$1
  local deadline=$((SECONDS + 30))
  raw_log=""

  while true; do
    local raw_logs=()
    if [[ -d "$logs_dir/smoke" ]]; then
      # Portable across Bash 3.2 (macOS default): no mapfile.
      while IFS= read -r raw_entry; do
        raw_logs+=("$raw_entry")
      done < <(find "$logs_dir/smoke" -type f -name '*.stdin.raw' -print)
    fi
    if [[ "${#raw_logs[@]}" -eq 1 ]]; then
      raw_log="${raw_logs[0]}"
      return
    fi
    if [[ "${#raw_logs[@]}" -gt 1 ]]; then
      fail "expected exactly one smoke raw log, found ${#raw_logs[@]}"
    fi
    if ((SECONDS >= deadline)); then
      fail "timed out waiting for smoke raw log under $logs_dir/smoke"
    fi
    sleep 1
  done
}

workdir="$(mktemp -d)"
logs_dir="$workdir/logs"
data_dir="$workdir/data"
key_path="$workdir/smoke_ed25519"
config_path="$workdir/charon-smoke.toml"
mkdir -p "$logs_dir" "$data_dir"

ssh-keygen -t ed25519 -N "" -f "$key_path" -C "charon-smoke" >/dev/null
pubkey="$(<"$key_path.pub")"

cat >"$config_path" <<EOF
log_style = "text"

[listen]
address = "0.0.0.0:2022"
host_key_path = "/etc/charon/keys/proxy_host_ed25519"

[logs]
directory = "/var/log/charon/sessions"

[database]
path = "/var/lib/charon/charon.db"

[upstream]
host = "upstream"
port = 22
username = "demo"
password = "demo"
known_hosts_path = "/etc/charon/known_hosts"
timeout = "30s"

[forwarding]
tcp = true
agent = false
x11 = false

[analysis]
enabled = false
provider = "openai_compatible"
base_url = "https://openrouter.ai/api/v1"
api_key = ""
api_key_env = "CHARON_ANALYZER_API_KEY"
timeout = "30s"
workers = 1
backpressure_log_interval = "30s"
max_transcript_bytes = 200000
redact = true

[analysis.screener]
model = "qwen/qwen3.6-flash"
reasoning_effort = "low"

[analysis.investigator]
model = "openai/gpt-5.5-20260423"
reasoning_effort = "high"

[correlation]
enabled = true
lookback = "7d"
max_sessions_per_requester = 50
min_risk_for_investigation = "medium"

[[users]]
username = "smoke"
authorized_keys = [
  "$pubkey",
]
EOF

export CHARON_CONFIG="$config_path"
export CHARON_LOGS="$logs_dir"
export CHARON_DATA="$data_dir"
export COMPOSE_PROJECT_NAME="charon_smoke_$$"

compose_started=1
docker compose up -d --build upstream proxy

wait_port 127.0.0.1 2022 "proxy SSH" 60
wait_port 127.0.0.1 2222 "upstream SSH" 60

# An open TCP port only means the listener is bound; the proxy and the upstream
# sshd still need a moment before they can complete a full SSH handshake (the
# proxy dials the upstream per connection, and a just-started sshd may still be
# settling). Real automation retries a freshly started server, so do the same
# here instead of racing the very first packet.
run_ssh_smoke() {
  local deadline=$((SECONDS + 60))
  local last=""
  while true; do
    if last="$(
      ssh -i "$key_path" \
        -p 2022 \
        -o IdentitiesOnly=yes \
        -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null \
        -o ConnectTimeout=5 \
        smoke@127.0.0.1 \
        "echo smoke-ok" 2>&1
    )"; then
      if [[ "$last" == *"smoke-ok"* ]]; then
        ssh_output="$last"
        return 0
      fi
    fi
    if ((SECONDS >= deadline)); then
      fail "ssh command never returned smoke-ok within 60s: $last"
    fi
    sleep 2
  done
}

run_ssh_smoke

wait_for_raw_log "$logs_dir"
if ! grep -Fq "echo smoke-ok" "$raw_log"; then
  fail "raw log $raw_log does not contain echo smoke-ok"
fi
