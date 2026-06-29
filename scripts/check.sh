#!/bin/sh
set -eu

tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT

go test ./...
go build -o "$tmpdir/charon" ./cmd/charon
go build -o "$tmpdir/charon-analyzer" ./cmd/charon-analyzer
docker compose config >/dev/null
