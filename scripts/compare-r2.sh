#!/usr/bin/env bash
# Full release comparison. Historical sources come from git archive, so this
# never switches the working tree or changes the pinned Go checkout.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p "${CARGO_TARGET_DIR:-target}"
export CARGO_TARGET_DIR
CARGO_TARGET_DIR=$(cd "${CARGO_TARGET_DIR:-target}" && pwd)
host=$(rustc -vV | sed -n 's/^host: //p')
out=${NUTS_BENCH_DIR:-$CARGO_TARGET_DIR/release-bench}
mkdir -p "$out/bin"
out=$(cd "$out" && pwd)
bin="$out/bin"
work=$(mktemp -d "$out/source.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM
unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS NUTS_PROFILE_USE NUTS_PROFILE_GENERATE NUTS_TURBO_OUT
export NUTS_ALLOCATOR=${NUTS_ALLOCATOR:-mimalloc}
export NUTS_CPU=native
case "$NUTS_ALLOCATOR" in
    system) base=native ;;
    mimalloc|jemalloc) base=$NUTS_ALLOCATOR ;;
    *) echo "Invalid allocator" >&2; exit 2 ;;
esac

snapshot() {
    mkdir "$work/$1"
    git archive "$2" | tar -xf - -C "$work/$1"
}

# An archived source tree can have older file times than an artifact from
# another revision of the same workspace. Never share targets across them.
check_binaries() {
    python3 - "$@" <<'PY'
import hashlib,sys
seen={}
for path in sys.argv[1:]:
    with open(path, "rb") as binary:
        digest=hashlib.file_digest(binary,"sha256").hexdigest()
    if digest in seen:
        raise SystemExit(f"Duplicate variants: {path} and {seen[digest]}")
    seen[digest]=path
PY
}

source_digest() {
    PYTHONPATH=scripts python3 -c 'from benchmark import source_digest; print(source_digest())'
}

check_source() {
    [[ $1 == "$(source_digest)" ]] ||
        { echo "Build inputs changed. Repeat the paths stage before final." >&2; exit 1; }
}

build_comparison() {
    scripts/oracle.sh
    snapshot r1 v6.2.23-r1
    (
        export CARGO_TARGET_DIR="$work/target-r1"
        cd "$work/r1"
        cargo build --locked --release -p nuts-node
        cp "$CARGO_TARGET_DIR/release/nuts-node" "$bin/r1"
        cargo bench --locked -p nuts-auth --bench hot_paths -- --noplot
    )
    CARGO_TARGET_DIR="$work/target-r1" python3 scripts/bench_report.py --save-criterion "$out/criterion-r1.json"
    snapshot profile 2baad01ed6f6
    (
        export CARGO_TARGET_DIR="$work/target-profile"
        cd "$work/profile"
        for variant in fat native mimalloc jemalloc; do
            features=""
            case "$variant" in
                native) export RUSTFLAGS="-C target-cpu=native" ;;
                mimalloc|jemalloc) features="alloc-$variant" ;;
            esac
            cargo build --locked --target "$host" --profile turbo -p nuts-node --bin nuts-node --features "$features"
            cp "$CARGO_TARGET_DIR/$host/turbo/nuts-node" "$bin/$variant"
        done
    )
    python3 scripts/benchmark.py --no-go --out "$out/build.json" \
        --rust "r1=$bin/r1" --rust "fat=$bin/fat" --rust "native=$bin/native" \
        --rust "mimalloc=$bin/mimalloc" --rust "jemalloc=$bin/jemalloc"
    scripts/bench-go.sh | tee "$out/go.txt"
}

path_comparison() (
    inputs=$(source_digest)
    # Keep the first allocator winner fixed while measuring the code changes.
    export NUTS_ALLOCATOR=mimalloc
    snapshot ld a81a08dedcd2
    snapshot shared 9ebc585be3a5
    for variant in ld shared; do
        CARGO_TARGET_DIR="$work/target-$variant" NUTS_SIMD_JSON=0 \
            NUTS_TURBO_OUT="$bin/$variant" "$work/$variant/scripts/build-turbo.sh"
    done
    snapshot encoder 1da23ef15fd6
    export CARGO_TARGET_DIR="$work/target-encoder"
    NUTS_SIMD_JSON=0 NUTS_TURBO_OUT="$bin/grouped" "$work/encoder/scripts/build-turbo.sh"
    NUTS_SIMD_JSON=1 NUTS_TURBO_OUT="$bin/wide" "$work/encoder/scripts/build-turbo.sh"
    export CARGO_TARGET_DIR="$work/target-current"
    NUTS_SIMD_JSON=0 NUTS_TURBO_OUT="$bin/tight" scripts/build-turbo.sh
    NUTS_SIMD_JSON=1 NUTS_TURBO_OUT="$bin/simd" scripts/build-turbo.sh
    check_source "$inputs"
    check_binaries "$bin/mimalloc" "$bin/ld" "$bin/shared" "$bin/grouped" "$bin/wide" "$bin/tight" "$bin/simd"
    python3 scripts/benchmark.py --no-go --out "$out/paths.json" \
        --rust "base=$bin/mimalloc" --rust "ld=$bin/ld" --rust "shared=$bin/shared" \
        --rust "grouped=$bin/grouped" --rust "wide=$bin/wide" --rust "tight=$bin/tight" --rust "simd=$bin/simd"
)

allocator_comparison() {
    inputs=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["source_sha256"])' "$out/paths.json")
    check_source "$inputs"
    # Normalization reuse changes allocation pressure. Check the choice again.
    NUTS_ALLOCATOR=system NUTS_SIMD_JSON=1 NUTS_TURBO_OUT="$bin/late-native" scripts/build-turbo.sh
    NUTS_ALLOCATOR=jemalloc NUTS_SIMD_JSON=1 NUTS_TURBO_OUT="$bin/late-jemalloc" scripts/build-turbo.sh
    cp "$bin/simd" "$bin/late-mimalloc"
    check_source "$inputs"
    check_binaries "$bin/late-native" "$bin/late-mimalloc" "$bin/late-jemalloc"
    python3 scripts/benchmark.py --no-go --out "$out/allocators.json" \
        --rust "native=$bin/late-native" --rust "mimalloc=$bin/late-mimalloc" --rust "jemalloc=$bin/late-jemalloc"
}

final_comparison() {
    inputs=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["source_sha256"])' "$out/paths.json")
    check_source "$inputs"
    # Repeat the encoder comparison beside the PGO control, using the
    # selected allocator and reversing the order of the first comparison.
    if [[ $base == mimalloc ]]; then
        cp "$bin/tight" "$bin/late-serde"
    else
        NUTS_SIMD_JSON=0 NUTS_TURBO_OUT="$bin/late-serde" scripts/build-turbo.sh
    fi
    export NUTS_SIMD_JSON=1
    scripts/build-pgo.sh
    check_source "$inputs"
    turbo="$CARGO_TARGET_DIR/turbo/bin/nuts-node"
    check_binaries "$bin/late-$base" "$bin/late-serde" "$turbo"
    profile=$(cat "$CARGO_TARGET_DIR/turbo/profile-path")
    cp "${profile%.profdata}.training.json" "$out/training.json"
    basename "$profile" .profdata >"$out/profile.sha256"
    NUTS_PROFILE_USE="$profile" scripts/build-turbo.sh bench
    python3 scripts/bench_report.py --save-criterion "$out/criterion-r2.json" --simd
    python3 scripts/benchmark.py --no-go --out "$out/pgo.json" \
        --rust "plain=$bin/late-$base" --rust "serde=$bin/late-serde" --rust "pgo=$turbo"
    python3 scripts/benchmark.py --out "$out/http.json" --rust "r1=$bin/r1" --rust "r2=$turbo"
    python3 scripts/bench_distinct.py --r1 "$bin/r1" --r2 "$turbo" --out "$out/distinct.json"
    python3 scripts/benchmark.py --no-go --only s2s --connections 1 --out "$out/serial.json" \
        --rust "shared=$bin/shared" --rust "grouped=$bin/grouped"
    python3 scripts/bench_report.py --results "$out" --allocator "$base"
}

case ${1:-all} in
    build) build_comparison ;;
    paths) path_comparison ;;
    allocators) allocator_comparison ;;
    final) final_comparison ;;
    all) build_comparison; path_comparison; allocator_comparison; final_comparison ;;
    *) echo "Usage: $0 [all|build|paths|allocators|final]" >&2; exit 2 ;;
esac
