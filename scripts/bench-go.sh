#!/bin/sh
# A test-only overlay lets the Go benchmark access the actual IAM store.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
ref=${REF:-/tmp/nuts-node-v6.2.23}
cd "$ref"
test "$(git rev-parse HEAD)" = 9c3bc8e0a2ada88973399f3066d63590df229c6e
test -z "$(git --no-optional-locks status --porcelain)"
export GOTOOLCHAIN=go1.26.12 CGO_ENABLED=0
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
python3 - "$here" "$(go list -f '{{.Dir}}' ./auth/api/iam)" > "$work/overlay.json" <<'PY'
import json,sys
print(json.dumps({"Replace":{sys.argv[2]+"/rust_comparison_test.go":sys.argv[1]+"/bench-go/hot_paths_test.go"}}))
PY
go test -mod=readonly -overlay "$work/overlay.json" -run '^$' -bench '^BenchmarkNuts' \
    -benchtime=5s -count=3 "$@" ./auth/api/iam
