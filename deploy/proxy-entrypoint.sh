#!/bin/sh
set -eu

mkdir -p /etc/charon /etc/charon/keys /var/lib/charon /var/log/charon/sessions

if [ ! -s /etc/charon/keys/proxy_host_ed25519 ]; then
  ssh-keygen -t ed25519 -N "" -f /etc/charon/keys/proxy_host_ed25519 -C "charon-proxy-lab" >/dev/null
fi

if [ "${CHARON_SSH_KEYSCAN:-1}" = "1" ]; then
  upstream_host="${CHARON_UPSTREAM_HOST:-upstream}"
  upstream_port="${CHARON_UPSTREAM_PORT:-22}"
  for _ in $(seq 1 30); do
    # The upstream only has an ed25519 host key; scanning just that type avoids
    # noisy "no matching host key type" negotiation failures for rsa/ecdsa/sk-*.
    if ssh-keyscan -t ed25519 -p "$upstream_port" "$upstream_host" >/etc/charon/known_hosts 2>/dev/null; then
      break
    fi
    sleep 1
  done
fi

exec /usr/local/bin/charon "$@"
