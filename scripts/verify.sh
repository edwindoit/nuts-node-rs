#!/bin/sh
set -eu
export REF="${REF:-/tmp/nuts-node-v6.2.23}"
export NUTS_TOOLS="${NUTS_TOOLS:-/tmp/nuts-tools}"
cd "$(dirname "$0")/.."
# Rust's test harness needs unwinding. Run process tests on the exact
# panic=abort artifact when explicitly selected, never a rebuilt stand-in.
# A test running in a temporary directory needs an absolute binary path.
case "${NUTS_TEST_PROFILE:-debug}" in
    debug) set -- ;;
    release) set -- --release ;;
    *) echo "NUTS_TEST_PROFILE must be debug or release" >&2; exit 2 ;;
esac
target=${CARGO_TARGET_DIR:-target}
case "$target" in
    /*) ;;
    *) target="$PWD/$target" ;;
esac
export RUST_NODE="${RUST_NODE:-$target/${NUTS_TEST_PROFILE:-debug}/nuts-node}"
features=""
core_features=""
if [ "${NUTS_TEST_TURBO:-0}" = 1 ]; then
    test "${NUTS_TEST_PROFILE:-debug}" = release ||
        { echo "Turbo verification requires NUTS_TEST_PROFILE=release" >&2; exit 2; }
    export RUST_NODE="$target/turbo/bin/nuts-node"
    export NUTS_TEST_OFFER="$target/release/examples/offer"
    test -x "$RUST_NODE" || { echo "Build turbo first" >&2; exit 1; }
    features=$(cat "$target/turbo/bin/features")
    case "$features" in *simd-json*) core_features=nuts-core/simd-json ;; esac
    python3 -c 'import hashlib,sys; print("Testing",sys.argv[1],hashlib.file_digest(open(sys.argv[1],"rb"),"sha256").hexdigest())' "$RUST_NODE"
    PYTHONPATH=scripts python3 -c 'from ops import shutdown; shutdown()'
fi
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
if [ -n "$features" ]; then
    cargo clippy --workspace --all-targets --locked --features "$features" -- -D warnings
fi
cargo test "$@" --workspace --all-targets --locked --features "$features"
cargo test "$@" --workspace --doc --locked --features "$features"
if [ -n "${NUTS_TEST_DATABASE:-}" ]; then
    cargo test "$@" -p nuts-storage --locked --features "$core_features" postgres -- --ignored
fi
if [ "${NUTS_TEST_TURBO:-0}" != 1 ]; then
    cargo build "$@" --locked -p nuts-node
fi
if [ -n "${NUTS_TEST_DATABASE:-}" ] && [ -n "${NUTS_TEST_PG_TOOLS:-}" ]; then
    python3 scripts/postgres.py
fi
deps=$(cargo tree --all-features --workspace --locked)
if printf '%s\n' "$deps" | grep -Eq ' (openssl(-sys)?|native-tls) v'; then
    echo "Unexpected TLS implementation" >&2
    exit 1
fi
python3 - <<'PY'
import json,subprocess
from pathlib import Path
meta=json.loads(subprocess.check_output(["cargo","metadata","--format-version=1","--no-deps","--locked"]))
targets=[Path(t["src_path"]) for package in meta["packages"] for t in package["targets"]]
for path in targets:
    if not path.read_text().startswith("#![forbid(unsafe_code)]"):
        raise SystemExit(f"unsafe code prohibition missing from {path}")
print(f"Verified unsafe_code prohibition on {len(targets)} targets and TLS dependency tree")
PY
if [ -x "${ORACLE:-/tmp/nuts-tools/nuts}" ]; then
    python3 scripts/matrix.py --check
    python3 scripts/contracts.py
    python3 scripts/cli.py
    python3 scripts/crypto.py
    python3 scripts/ops.py
fi
if [ -x "${NUTS_TOOLS:-/tmp/nuts-tools}/nuts-local-ca" ]; then
    cargo test "$@" --locked -p nuts-vcr --features "$core_features" --test exchange_oracle -- --ignored --nocapture
    python3 scripts/security.py
    python3 scripts/certificates.py
    if [ -n "${NUTS_TEST_DATABASE:-}" ] && [ -n "${NUTS_TEST_PG_TOOLS:-}" ]; then
        python3 scripts/pg_tls.py
    fi
    python3 scripts/storage.py
    python3 scripts/vdr.py
    python3 scripts/cache.py
    python3 scripts/vcr.py
    python3 scripts/discovery.py
    python3 scripts/iam.py
    python3 scripts/openid4vp.py
    python3 scripts/authorization_code.py
    python3 scripts/employee.py
    python3 scripts/upstream.py
    cargo test "$@" --locked -p nuts-pki --features "$core_features" -- --ignored
    python3 scripts/denylist.py
    if [ -x "${NUTS_TOOLS:-/tmp/nuts-tools}/nuts-offer-driver" ]; then
        cargo build "$@" --locked -p nuts-node --features "$features" --example offer
        python3 scripts/issuance.py
        python3 scripts/registry.py
    fi
fi
