#!/usr/bin/env bash
set -euo pipefail

case "${1:-}" in
    docker|podman) runtime=$1 ;;
    *) echo "Usage: $0 docker|podman" >&2; exit 2 ;;
esac

cd "$(dirname "$0")/.."
app="health-$(openssl rand -hex 6)"
image="localhost/$app:fixture"
cleanup() {
    "$runtime" ps -aq --filter "label=slip.app=$app" | while read -r id; do
        "$runtime" rm -f "$id"
    done
    "$runtime" network rm "$app" >/dev/null 2>&1 || true
    "$runtime" rmi "$image" >/dev/null 2>&1 || true
}
trap cleanup EXIT

"$runtime" build -t "$image" tests/fixtures/health-app
id=$("$runtime" image inspect "$image" | jq -er '.[0] | .Id // .ID')
export SLIP_TEST_RUNTIME="$runtime" SLIP_TEST_APP="$app" SLIP_TEST_IMAGE_ID="sha256:${id#sha256:}"
result=$(cargo test --locked -p slip-deploy --lib live_health_and_immutable_redeploy -- --ignored --nocapture) || {
    echo "$result"
    exit 1
}
echo "$result"
grep -q 'test result: ok. 1 passed;' <<< "$result"
