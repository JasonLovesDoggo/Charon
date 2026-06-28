#!/bin/sh
set -eu

if [ ! -s /etc/ssh/ssh_host_ed25519_key ]; then
  ssh-keygen -t ed25519 -N "" -f /etc/ssh/ssh_host_ed25519_key -C "charon-upstream-lab" >/dev/null
fi

chmod 600 /etc/ssh/ssh_host_ed25519_key
exec /usr/sbin/sshd -D -e
