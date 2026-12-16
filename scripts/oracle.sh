#!/bin/sh
# Build the pinned Go reference without editing the checkout.
set -eu
ref=${REF:-/tmp/nuts-node-v6.2.23}
out=${ORACLE:-/tmp/nuts-tools/nuts}
commit=9c3bc8e0a2ada88973399f3066d63590df229c6e
if [ ! -d "$ref" ]; then
    git clone --single-branch --depth 1 --branch v6.2.23 https://github.com/nuts-foundation/nuts-node "$ref"
    chmod -R a-w "$ref"
fi
cd "$ref"
test "$(git rev-parse HEAD)" = "$commit"
test "$(git rev-parse v6.2.23^{commit})" = "$commit"
test -z "$(git --no-optional-locks status --porcelain)"
mkdir -p "$(dirname "$out")"
pkg=github.com/nuts-foundation/nuts-node/v6/core
export CGO_ENABLED=0 GOTOOLCHAIN=go1.26.12
go build -mod=readonly -ldflags="-w -s -X '$pkg.GitCommit=$commit' -X '$pkg.GitBranch=v6.2.23' -X '$pkg.GitVersion=v6.2.23'" -o "$out" .
go mod verify
"$out" server --help >/dev/null
