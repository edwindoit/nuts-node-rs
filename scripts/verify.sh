#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
if [ -n "${NUTS_TEST_DATABASE:-}" ]; then
    cargo test -p nuts-storage --locked postgres -- --ignored
fi
cargo build --locked -p nuts-node
if cargo tree -e normal --workspace --locked | grep -Eq ' (openssl(-sys)?|native-tls) v'; then
    echo "Unexpected TLS implementation" >&2
    exit 1
fi
if [ -x "${ORACLE:-/tmp/nuts-tools/nuts}" ]; then
    python3 scripts/ops.py
fi
if [ -x "${NUTS_TOOLS:-/tmp/nuts-tools}/nuts-local-ca" ]; then
    python3 scripts/vdr.py
fi
