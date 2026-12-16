#!/usr/bin/env bash
# Train on the production HTTP paths and the in-process Criterion suite.
set -euo pipefail
cd "$(dirname "$0")/.."
host=$(rustc -vV | sed -n 's/^host: //p')
profdata=${LLVM_PROFDATA:-"$(rustc --print sysroot)/lib/rustlib/$host/bin/llvm-profdata"}
if [[ ! -x "$profdata" ]]; then
    echo "Install the matching tool with rustup component add llvm-tools-preview" >&2
    exit 1
fi
root=${CARGO_TARGET_DIR:-"$PWD/target"}/turbo
mkdir -p "$root"
root=$(cd "$root" && pwd)
work=$(mktemp -d "$root/train.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM
mkdir "$work/raw"
unset NUTS_PROFILE_USE NUTS_TURBO_OUT
export NUTS_PROFILE_GENERATE="$work/raw"
NUTS_TURBO_OUT="$work/instrumented" scripts/build-turbo.sh

# Use separate profile names per process. Fail if either trainer emitted
# nothing. The HTTP client validates every response and all fresh grants.
LLVM_PROFILE_FILE="$work/raw/http-%p-%m.profraw" python3 scripts/benchmark.py \
    --no-go --rust "train=$work/instrumented" --trials 1 --startups 1 \
    --measure-ms 3000 --warmup-ms 500 --out "$work/training.json"
LLVM_PROFILE_FILE="$work/raw/bench-%p-%m.profraw" scripts/build-turbo.sh bench \
    --warm-up-time 0.1 --measurement-time 0.5 --sample-size 10
unset NUTS_PROFILE_GENERATE
"$profdata" merge --failure-mode=any -o "$work/http.profdata" "$work"/raw/http-*.profraw
"$profdata" merge --failure-mode=any -o "$work/bench.profdata" "$work"/raw/bench-*.profraw
# Dedicated microbenchmarks generate millions of cache hits. Favor HTTP.
"$profdata" merge --weighted-input="8,$work/http.profdata" \
    --weighted-input="1,$work/bench.profdata" -o "$work/merged.profdata"
"$profdata" show "$work/merged.profdata"
# Changing the filename also invalidates Cargo's profile-use fingerprint.
digest=$(python3 -c 'import hashlib,sys; print(hashlib.file_digest(open(sys.argv[1],"rb"),"sha256").hexdigest())' "$work/merged.profdata")
profile="$root/$digest.profdata"
mv "$work/merged.profdata" "$profile"
NUTS_PROFILE_USE="$profile" scripts/build-turbo.sh
# Keep the sanitized training counts beside the profile for reproducibility.
cp "$work/training.json" "$root/$digest.training.json"
printf '%s\n' "$profile" > "$root/profile-path"
printf 'Merged profile %s\n' "$profile"
