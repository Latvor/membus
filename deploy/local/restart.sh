#!/bin/sh
# Run from any directory with the same Compose environment used at startup.
set -eu
cd "$(dirname "$0")"
compose() { docker compose -f compose.yaml "$@"; }
admin() { compose exec -T facade curl -fsS -X POST "http://127.0.0.1:8081/admin/$1"; }

admin pause
# Keep admission closed if stop, replacement, health or identity checks fail.
compose stop membus
compose up --no-build --pull never --no-deps --force-recreate --wait -d membus
admin resume
