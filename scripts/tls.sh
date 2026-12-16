#!/bin/sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
ref=${REF:-/tmp/nuts-node-v6.2.23}
out=${NUTS_TOOLS:-/tmp/nuts-tools}
mkdir -p "$out"
export GOTOOLCHAIN=go1.26.12 CGO_ENABLED=0
go build -o "$out/tlsproxy" "$here/tlsproxy/main.go"
go build -o "$out/x509-cases" "$here/oracle-ca/x509_cases.go"
cd "$ref"
commit=9c3bc8e0a2ada88973399f3066d63590df229c6e
test "$(git rev-parse HEAD)" = "$commit"
test -z "$(git --no-optional-locks status --porcelain)"
python3 - "$here" "$out" "$(go list -f '{{.Dir}}')" <<'PY'
import os,json,sys
here,out,ref=sys.argv[1:]
with open(out+"/overlay.json","w") as f:
    json.dump({"Replace":{os.path.join(ref,"interop_ca.go"):here+"/oracle-ca/init.go"}},f)
PY
go list -overlay "$out/overlay.json" -f '{{.GoFiles}}' | grep -q interop_ca.go
pkg=github.com/nuts-foundation/nuts-node/v6/core
go build -overlay "$out/overlay.json" -mod=readonly -ldflags="-w -s -X '$pkg.GitCommit=$commit' -X '$pkg.GitBranch=v6.2.23' -X '$pkg.GitVersion=v6.2.23'" -o "$out/nuts-local-ca" .
go build -mod=readonly -o "$out/nuts-offer-driver" "$here/oracle-ca/init.go" "$here/oracle-ca/issuer.go"
go build -mod=readonly -o "$out/pex" "$here/oracle-ca/pex.go"
go build -mod=readonly -o "$out/check-proof" "$here/oracle-ca/proof.go"
go build -mod=readonly -o "$out/collector" "$here/oracle-ca/collector.go"
go build -mod=readonly -o "$out/x509-vc" "$here/oracle-ca/x509.go"
go build -mod=readonly -o "$out/sign-denylist" "$here/oracle-ca/denylist.go"
go build -mod=readonly -o "$out/internal-tokens" "$here/oracle-ca/internal.go"
