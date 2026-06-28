#!/bin/sh
set -eu

go test ./...
go build ./cmd/charon
rm -f charon
docker compose config >/dev/null
