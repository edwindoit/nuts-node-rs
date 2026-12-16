#!/usr/bin/env bash
# Build the native host only. No Cargo config or shell profile is modified.
set -euo pipefail
cd "$(dirname "$0")/.."
host=$(rustc -vV | sed -n 's/^host: //p')
target=${CARGO_TARGET_DIR:-"$PWD/target"}
out="$target/turbo/bin"
allocator=${NUTS_ALLOCATOR:-mimalloc}
case "$allocator" in
    system) features="" ;;
    mimalloc|jemalloc) features="alloc-$allocator" ;;
    *) echo "NUTS_ALLOCATOR must be system, mimalloc or jemalloc" >&2; exit 2 ;;
esac
case ${NUTS_SIMD_JSON:-1} in
    0) ;;
    1) features="$features simd-json" ;;
    *) echo "NUTS_SIMD_JSON must be 0 or 1" >&2; exit 2 ;;
esac

# Keep host tools out of the profile. Encoded flags preserve spaces in paths.
flags=$'-C\x1f'"target-cpu=${NUTS_CPU:-native}"
if [[ -n ${NUTS_PROFILE_GENERATE:-} ]]; then
    [[ -z ${NUTS_PROFILE_USE:-} && $NUTS_PROFILE_GENERATE == /* && -d $NUTS_PROFILE_GENERATE ]] ||
        { echo "Use a separate absolute directory for profile generation" >&2; exit 2; }
    flags+=$'\x1f'"-Cprofile-generate=$NUTS_PROFILE_GENERATE"
elif [[ -n ${NUTS_PROFILE_USE:-} ]]; then
    [[ $NUTS_PROFILE_USE == /* && -s $NUTS_PROFILE_USE ]] ||
        { echo "NUTS_PROFILE_USE must name an absolute, non-empty profile" >&2; exit 2; }
    flags+=$'\x1f'"-Cprofile-use=$NUTS_PROFILE_USE"
fi
export CARGO_ENCODED_RUSTFLAGS="$flags"
common=(--locked --profile turbo --target "$host" --features "$features")
case ${1:-build} in
    build)
        cargo build "${common[@]}" -p nuts-node --bin nuts-node
        mkdir -p "$out"
        binary="${NUTS_TURBO_OUT:-$out/nuts-node}"
        cp "$target/$host/turbo/nuts-node" "$binary"
        if [[ -z ${NUTS_TURBO_OUT:-} ]]; then
            printf '%s\n' "$features" > "$out/features"
        fi
        printf 'Built %s\n' "$binary"
        ;;
    bench)
        shift
        cargo bench "${common[@]}" -p nuts-node --bench hot_paths -- --noplot "$@"
        ;;
    *) echo "Usage: $0 [build|bench [Criterion options]]" >&2; exit 2 ;;
esac
