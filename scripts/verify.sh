#!/bin/sh
set -eu
export REF="${REF:-/tmp/nuts-node-v6.2.23}"
export NUTS_TOOLS="${NUTS_TOOLS:-/tmp/nuts-tools}"
cd "$(dirname "$0")/.."
# Pass the same profile to Rust tests, examples and the two process harnesses.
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
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test "$@" --workspace --locked
cargo test "$@" --locked -p nuts-auth --bench hot_paths
if [ -n "${NUTS_TEST_DATABASE:-}" ]; then
    cargo test "$@" -p nuts-storage --locked postgres -- --ignored
fi
cargo build "$@" --locked -p nuts-node
if [ -n "${NUTS_TEST_DATABASE:-}" ] && [ -n "${NUTS_TEST_PG_TOOLS:-}" ]; then
    python3 scripts/postgres.py
fi
deps=$(cargo tree -e normal --workspace --locked)
if printf '%s\n' "$deps" | grep -Eq ' (openssl(-sys)?|native-tls) v'; then
    echo "Unexpected TLS implementation" >&2
    exit 1
fi
if [ -x "${ORACLE:-/tmp/nuts-tools/nuts}" ]; then
    python3 scripts/matrix.py --check
    python3 scripts/contracts.py
    python3 scripts/cli.py
    python3 scripts/crypto.py
    python3 scripts/ops.py
fi
if [ -x "${NUTS_TOOLS:-/tmp/nuts-tools}/nuts-local-ca" ]; then
    cargo test "$@" --locked -p nuts-vcr --test exchange_oracle -- --ignored --nocapture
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
    cargo test "$@" --locked -p nuts-pki -- --ignored
    python3 scripts/denylist.py
    if [ -x "${NUTS_TOOLS:-/tmp/nuts-tools}/nuts-offer-driver" ]; then
        cargo build "$@" --locked -p nuts-node --example offer
        python3 scripts/issuance.py
        python3 scripts/registry.py
    fi
fi
