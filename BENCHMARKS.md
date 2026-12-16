# Nuts v6.2.23 performance

Go at `9c3bc8e0a2ad`, Rust `v6.2.23-r1` at `1ec62ba8158c` and the `v6.2.23-r2` turbo build from `051ba964fdf6` ran on the same host, one server at a time.
The client checked **18,622,904 responses** in the three-way run, excluding warm-up. It rejected any wrong status, missing response marker or repeated service token. 0 responses reached the one-second histogram bucket.

## Throughput

Values are medians of five trials in requests per second. Ratios divide the two medians.

| Request | Go | R1 | R2 | R2 / Go | R2 / R1 |
|---|---:|---:|---:|---:|---:|
| Status | 79,693 | 99,732 | 103,140 | 1.29× | 1.03× |
| Local did:web | 6,837 | 53,602 | 63,554 | 9.30× | 1.19× |
| Active token | 16,641 | 84,858 | 88,812 | 5.34× | 1.05× |
| Verify JWT VC | 3,261 | 32,693 | 45,035 | 13.81× | 1.38× |
| Verify JSON-LD VC | 2,734 | 7,725 | 45,822 | 16.76× | 5.93× |
| New service token | 922 | 1,770 | 2,900 | 3.14× | 1.64× |

The geometric mean of the six throughput ratios was **6.00× Go** and **1.61× R1**. Each operation has equal weight.

## Latency

Microseconds, median of the five trial percentiles. Lower is better.

| Request | Go p50 | R1 p50 | R2 p50 | Go p99 | R1 p99 | R2 p99 |
|---|---:|---:|---:|---:|---:|---:|
| Status | 147 | 113 | 111 | 303 | 239 | 228 |
| Local did:web | 1,612 | 213 | 180 | 4,098 | 480 | 387 |
| Active token | 581 | 132 | 125 | 2,349 | 312 | 304 |
| Verify JWT VC | 3,554 | 332 | 240 | 6,762 | 993 | 700 |
| Verify JSON-LD VC | 4,343 | 1,488 | 237 | 7,274 | 2,846 | 646 |
| New service token | 12,861 | 5,887 | 3,356 | 17,332 | 12,734 | 12,334 |

## Startup and resident memory

| Server | Startup ms | Range ms | Ready MiB | Reads MiB | Loaded MiB | Binary MiB |
|---|---:|---:|---:|---:|---:|---:|
| Go v6.2.23 | 169.2 | 164.1–181.1 | 53.3 | 113.0 | 134.5 | 61.7 |
| Rust R1 | 18.5 | 15.6–19.7 | 22.7 | 52.4 | 94.6 | 36.5 |
| Rust R2 turbo | 15.9 | 15.3–22.7 | 21.0 | 44.3 | 94.2 | 14.9 |

Each binary ran once before 21 timed launches. Startup ends at the first successful internal `/status` response. The harness polls every 2 ms after connection errors and uses a new database for every launch.
Ready RSS is the median at readiness. Reads and Loaded give the median of the largest server RSS sample in each trial before and including fresh token issuance, respectively. Faster servers issue and retain more tokens in the same time. The harness samples with `ps` after each workload, so it can miss peaks. Client memory is excluded.

## What changed throughput

Each row compares two builds in the same run. The two mean columns use geometric means across six workloads. Higher throughput and lower p99 are better. Small differences can be noise.

| Change | Status | DID | Active | JWT | JSON-LD | New token | Mean req/s | Mean p99 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Fat LTO profile | +1.6% | +1.3% | +7.0% | +2.8% | +16.8% | +3.8% | +5.4% | -7.9% |
| Native CPU | -0.9% | +0.1% | -2.1% | +4.5% | -8.2% | -0.3% | -1.2% | +2.2% |
| mimalloc before code changes | +0.7% | +2.6% | +3.2% | +3.9% | +65.7% | -0.1% | +10.6% | -10.5% |
| jemalloc before code changes | +2.7% | +1.2% | +3.6% | +4.7% | +38.0% | +3.5% | +8.3% | -8.0% |
| JSON-LD digest reuse | -0.0% | +1.0% | -1.9% | +1.0% | +192.5% | +3.1% | +20.2% | -16.7% |
| Shared router state | -0.5% | +13.9% | +2.1% | +28.6% | +26.7% | +3.0% | +11.7% | -9.7% |
| SQLite group commit | +1.0% | -1.6% | -3.9% | -1.8% | +3.4% | +39.5% | +5.2% | +3.9% |
| Compact cached bodies | +0.2% | -0.1% | +1.7% | +0.3% | -2.6% | -3.7% | -0.7% | +0.2% |
| SIMD encoding on mimalloc | +2.3% | +4.3% | +2.2% | +0.7% | +9.3% | -0.6% | +3.0% | -4.7% |
| mimalloc after code changes | -1.1% | -2.8% | +1.2% | +2.7% | +5.1% | +3.1% | +1.3% | -0.2% |
| jemalloc after code changes | -1.7% | -1.6% | -3.3% | +2.7% | +2.1% | +3.2% | +0.2% | +1.6% |
| SIMD encoding recheck | -1.1% | -2.4% | -1.3% | -1.3% | +1.2% | +3.1% | -0.3% | -0.7% |
| PGO | +2.7% | +2.0% | +1.6% | +12.1% | +13.6% | -0.9% | +5.1% | -10.9% |

On this Apple M1 Pro, rustc emitted the same LLVM CPU name (`apple-m1`) and target features for the portable target and `-C target-cpu=native`. Both already expose NEON, AES, SHA-2 and LSE atomics. The native run shows no clear extra gain.

The first step bundles fat LTO, one code generation unit, abort on panic and symbol stripping at optimization level 3. Native CPU follows. Each allocator is compared with native system allocation. The code changes accumulate on mimalloc. A second allocator run checks whether the choice still holds after digest reuse. The SIMD recheck uses the release allocator and reverses the initial server order. PGO compares the final code with and without profile feedback.

### Allocators

Turbo uses **mimalloc**. Each request cell gives requests per second and p99 in microseconds. The two memory columns use MiB.

| Allocator | Status | DID | Active | JWT | JSON-LD | New token | Ready | Loaded |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Before · System | 104,067 / 226 | 56,602 / 411 | 87,398 / 311 | 35,144 / 788 | 7,699 / 3,120 | 1,820 / 12,435 | 19.7 | 90.8 |
| Before · mimalloc | 104,755 / 224 | 58,088 / 396 | 90,177 / 294 | 36,503 / 736 | 12,758 / 1,897 | 1,819 / 12,437 | 21.3 | 127.7 |
| Before · jemalloc | 106,844 / 220 | 57,295 / 451 | 90,558 / 292 | 36,813 / 713 | 10,625 / 1,998 | 1,884 / 12,980 | 23.2 | 117.1 |
| After · System | 105,590 / 225 | 68,290 / 385 | 90,204 / 300 | 46,534 / 615 | 41,349 / 835 | 2,663 / 12,998 | 19.8 | 76.9 |
| After · mimalloc | 104,454 / 223 | 66,372 / 400 | 91,303 / 304 | 47,780 / 593 | 43,440 / 804 | 2,745 / 13,277 | 21.5 | 97.0 |
| After · jemalloc | 103,819 / 226 | 67,206 / 360 | 87,186 / 331 | 47,812 / 653 | 42,217 / 819 | 2,750 / 13,219 | 23.5 | 103.3 |

### Encoder on real protocol values

The first SIMD implementation retained spare capacity reserved for worst-case string escaping. Loaded RSS was 196.3 MiB. Storing only the occupied bytes brought it to 95.2 MiB on the same allocator. The equivalent compact serde_json build used 96.9 MiB.

Criterion measures both encoders on the same decoded objects in the R2 executable. Each pair must produce identical bytes. Times are in nanoseconds.

| Value | serde_json | sonic-rs | Speedup |
|---|---:|---:|---:|
| JWT presentation claims | 739.3 | 275.0 | 2.69× |
| Extended introspection | 1,684.7 | 753.7 | 2.24× |
| Signed JSON-LD credential | 657.1 | 332.0 | 1.98× |

### Why these paths

On the M1 Pro, three-second [R1 stack samples](benchmarks/profile-r1.json) found JSON-LD processing in 1,536 of 1,988 non-wait samples during linked-data verification and 415 of 1,360 during service token issuance. Only 36 of 1,318 JWT verification samples showed selected JSON codec frames. Optimized code can inline calls. These counts guide profiling and do not estimate CPU time.

R2 reuses the two normalization digests for a previously verified signed document under embedded contexts. The 2,048-entry cache keys on a SHA-256 digest of the entire encoded value. Remote contexts bypass it. Verification still resolves the key, checks the signature and applies time and status checks. The public DID and verifier routes share server state. File-backed SQLite can commit up to 16 already queued session claims together. Each caller waits for a successful commit.

The local DID path already serves stored JSON. Active token hits reuse serialized responses. Discovery validates incoming pages and is outside these six workloads. A parser comparison mapped negative zero to positive zero with sonic-rs. The strict serde_json parser, duplicate and depth limits, raw values, float round trips and JSON-LD canonicalization remain unchanged. The SIMD feature only encodes decoded JWT claims, extended token evidence and the digest cache input.

## Microbenchmarks

Go uses the median of three five-second `testing.B` runs. Rust uses Criterion with 80 samples, a two-second warm-up and a five-second measurement target. Brackets give Criterion’s 95% confidence intervals. Fixture generation is outside the timed loops.

| Operation | Go | R1 | R2 |
|---|---:|---:|---:|
| Ed25519 (µs) | 62.01 | 39.25 [39.15–39.35] | 38.20 [38.05–38.34] |
| P-256 (µs) | 74.80 | 45.16 [44.87–45.65] | 46.03 [45.85–46.22] |
| P-384 (µs) | 511.02 | 169.08 [168.23–170.01] | 168.01 [167.81–168.24] |
| RSA-3072 PSS (µs) | 105.74 | 33.40 [33.33–33.47] | 33.07 [33.01–33.15] |
| PEX match (ns) | 33,275.00 | 235.13 [234.63–235.65] | 189.68 [188.12–191.65] |
| PEX miss (ns) | 11,241.00 | 80.61 [80.09–81.15] | 68.50 [68.08–69.06] |
| PEX selection and claims (ns) | 52,582.00 | 461.50 [456.46–467.45] | 354.60 [354.13–355.11] |
| Standard introspection (ns) | 112,363.00 | 372.29 [371.68–372.94] | 334.32 [333.04–335.48] |
| Extended introspection (ns) | 118,750.00 | 367.52 [364.94–371.27] | 338.67 [338.23–339.12] |
| Unknown token (µs) | 1.25 | 19.73 [19.62–19.87] | 19.10 [18.84–19.45] |

- JWS parses a signed compact token, verifies against a loaded public key and decodes claims. Clock checks are outside the timed operation.
- Presentation Exchange uses a parsed three-field policy and two signed credentials. The first fails the city constraint. The miss checks only that credential. Go’s match also constructs descriptor mappings.
- Both introspection cases return serialized responses. The Go test seeds the real in-memory session store with a signed presentation. Rust obtains a token from the RFC 021 handler and uses a cache of encoded responses. A miss queries Go memory or Rust in-memory SQLite. The implementations do different work, so use HTTP for the end-to-end comparison.

## Variation

Minimum and maximum requests per second across the five trials. Raw timings, response counts, latency percentiles and hashes are in [measurements-r2.json](benchmarks/measurements-r2.json).

| Request | Go | R1 | R2 |
|---|---:|---:|---:|
| Status | 77,839–83,185 | 99,636–102,642 | 102,864–107,770 |
| Local did:web | 6,768–7,262 | 51,482–56,507 | 58,234–66,753 |
| Active token | 16,100–18,095 | 81,412–87,732 | 87,046–92,447 |
| Verify JWT VC | 3,245–3,458 | 32,415–34,587 | 44,354–49,586 |
| Verify JSON-LD VC | 2,727–2,819 | 6,938–7,888 | 42,589–47,357 |
| New service token | 915–963 | 1,706–1,842 | 2,775–2,934 |

## One-connection controls

Each server issued 544 distinct JSON-LD credentials without a status list and restarted to clear memory. A Python client warmed up with 32 other credentials and verified the remaining 512 twice in the same order on one persistent connection. The table gives medians of five trials. Client overhead and concurrency differ from the main run.

| Server | Distinct req/s | p50 µs | p99 µs | Repeat req/s | p50 µs | p99 µs |
|---|---:|---:|---:|---:|---:|---:|
| Go v6.2.23 | 848 | 1,112 | 2,221 | 834 | 1,093 | 2,299 |
| Rust R1 | 1,148 | 853 | 1,120 | 1,148 | 845 | 1,099 |
| Rust R2 turbo | 1,621 | 601 | 789 | 5,860 | 158 | 275 |

With one Go client connection, fresh service tokens moved from 776 to 787 req/s (+1.3%) when group commit was enabled. This isolates the cost when no other request is queued. The 12-connection effect is in the ablation table.

## Method and limits

- Apple M1 Pro, 10 logical CPUs, 32 GiB RAM. Darwin 27.2.1 arm64. `go version go1.26.12 darwin/arm64`. `rustc 1.100.1 (20ddd0171 2026-11-25)`.
- PGO trained on 942,961 measured HTTP responses across all six operations and the Criterion suite. Training is separate from all reported benchmarks. The raw data records the merged profile digest and source fingerprint.
- Each trial rotates server order and read order. The Go client uses 12 persistent HTTP/1.1 connections on loopback with one request in flight per connection. It warms up for one second, measures for five seconds and drains outstanding requests. Timing includes response validation. Histograms round up to one microsecond.
- The servers use development mode, two listeners, filesystem keys, SQLite, the same policy and no internal bearer middleware. HTTP logging is off, verbosity is warn and output goes to the null device. Rust still formats internal audit events.
- Go uses memory for tokens and nonces. Rust persists hashed replay markers and encrypted token records. Concurrent SQLite claims can share a durable commit. PostgreSQL correctness was tested separately.
- Status and DID use the public listener. The internal listener handles introspection of a real DPoP token and repeated verification of two organization credentials without status lists. The DID is local. The JSON-LD result measures a warm normalization cache. A new document must still expand and normalize its graph.
- The last workload requests fresh DPoP-bound service tokens with `Cache-Control: no-cache`. It includes wallet selection, a signed JWT presentation with linked-data evidence, proof verification, replay storage and issuance. The client checks every grant for uniqueness, including warm-up.
- Client and server share the host. This closed-loop benchmark cannot predict queueing under open-loop overload, remote network latency, TLS overhead or PostgreSQL performance.

## Reproduction

Use [the build and measurement instructions](README.md#turbo-performance). The Go HTTP server uses the pinned source without an overlay. Only the Go microbenchmarks add a test file to the IAM package.
Run `python3 scripts/bench_report.py --replay` to regenerate this file. The [archived R1 measurements](benchmarks/measurements-r1.json) are separate from the R1 rerun above.
