#!/bin/sh
# Exercise an already-built image in a disposable, project-scoped Compose stack.
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d "${TMPDIR:-/tmp}/smoke.XXXXXXXX")
export COMPOSE_PROJECT_NAME="membus-smoke-$(basename "$tmp" | tr '[:upper:].' '[:lower:]-')"
export MEMBUS_IMAGE="${1:-membus:local}" MEMBUS_PORT=0
export MEMBUS_FACADE_IMAGE="$MEMBUS_IMAGE" MEMBUS_AUTH_FILE="$tmp/grant/auth.json"
unset MEMBUS_TOKEN MEMBUS_IDEMPOTENCY_KEY MEMBUS_ROLE_EPOCH MEMBUS_INCLUDE_RECEIPT
compose() { docker compose -f deploy/local/compose.yaml "$@"; }
cleanup() {
    compose down --volumes
    chmod u+w "$tmp/grant/auth.json"
    rm -f "$tmp/grant/auth.json" "$tmp/grant/invite.json" "$tmp/read" "$tmp/write"
    rmdir "$tmp/grant" "$tmp"
}
trap cleanup EXIT
trap 'exit 1' INT TERM
python3 scripts/membus_invite.py bootstrap "$tmp/grant" demo
compose up --no-build --pull never --wait -d || { compose logs; exit 1; }
addr=$(compose port facade 8080)
case "$addr" in 127.0.0.1:*) ;; *) exit 1;; esac
port=${addr##*:}
origin="http://$addr"
guest() { python3 scripts/membus_invite.py use "$tmp/grant/invite.json" "$port" "$@"; }
admin() { compose exec -T facade curl -fsS -X POST "http://127.0.0.1:8081/admin/$1"; }
check() { python3 -c "import json,sys; r=json.load(sys.stdin); assert $1, r"; }
point='{"point":{"namespace":"demo","key":"hello"}}'
membus-cli --origin "$origin" health | check 'r["ok"] and r["result"]["epoch"]'
compose exec -T facade membus-cli --origin http://127.0.0.1:8080 health | check 'r["ok"]'
guest
echo "$point" | membus-cli --origin "$origin" get | check 'r["failure"]["status"] == 401'
echo '{"point":{"namespace":"other","key":"hello"}}' | guest get | check 'r["failure"]["status"] == 401 and r["failure"]["error"] == "unauthorized"'
echo '{"value_utf8":"hi","expected":"Absent","ack":"Flush","indexes":{"ordered":[],"edges":[{"index_id":"links","src_id":[65],"dst_id":[66],"rel_label":[114],"meta":[]}]}}' |
    guest put demo hello | check 'r["ok"]'
echo "$point" | guest get | check 'r["result"]["value"] == "aGk="'
echo '{"namespace":"demo","index_id":"links","node_id_utf8":"A"}' |
    guest neighbors | check 'r["result"]["edges"][0]["dst_id"] == [66]'
echo '{"namespace":"demo","index_id":"links","frontier":[{"utf8":"A"},{"utf8":"B"}]}' |
    guest batch-neighbors | check 'len(r["result"]["views"]) == 2'
echo "Health, invite, namespace isolation, KV and graph passed on $addr"
admin pause | check 'r["cutover_hold"]["active"]'
if admin pause >/dev/null 2>&1; then exit 1; fi
compose stop membus
if admin resume >/dev/null 2>&1; then exit 1; fi
echo "$point" | guest get >"$tmp/read" &
reader=$!
echo '{"value_utf8":"ok","expected":"Absent","ack":"Flush"}' | guest put demo after >"$tmp/write" &
writer=$!
i=0
until compose exec -T facade curl -fsS http://127.0.0.1:8081/admin/status |
    check 'r["cutover_hold"]["waiting_ops"] == 2' 2>/dev/null; do
    i=$((i+1))
    [ "$i" -lt 30 ] || exit 1
    sleep 1
done
compose up --no-build --pull never --no-deps --force-recreate --wait -d membus
admin resume | check 'not r["cutover_hold"]["active"]'
wait "$reader"
wait "$writer"
check 'r["result"]["value"] == "aGk="' <"$tmp/read"
check 'r["ok"]' <"$tmp/write"
sh deploy/local/restart.sh >/dev/null
echo "[$point,{\"point\":{\"namespace\":\"demo\",\"key\":\"after\"}}]" |
    guest get-batch | check '[v["result"]["value"] for v in r["results"]] == ["aGk=", "b2s="]'
echo "Pause, bounded hold, fail-closed resume, restart and persistence passed"
