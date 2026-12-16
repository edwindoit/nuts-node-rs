# Benchmarks

These measurements compare upstream `v6.2.23` at `9c3bc8e0a2ad` with the Rust release at `acb37c142a46`.
The two server processes ran separately. The client and server shared one machine.
The client checked 9,990,492 measured responses for HTTP 200 and a workload-specific value. A failed check stops the run.

## HTTP results

Each cell is the median of the per-trial results. Latencies are in microseconds. The ratio divides Rust throughput by Go throughput.

| Request | Go req/s | Rust req/s | Ratio | Go p50 | Rust p50 | Go p99 | Rust p99 |
|---|---:|---:|---:|---:|---:|---:|---:|
| Status | 82,975 | 100,716 | 1.21× | 140 | 113 | 284 | 233 |
| Local did:web | 7,019 | 55,885 | 7.96× | 1,566 | 207 | 4,032 | 468 |
| Active token | 16,234 | 86,610 | 5.34× | 598 | 129 | 2,419 | 309 |
| Verify JWT VC | 3,302 | 33,439 | 10.13× | 3,518 | 324 | 6,623 | 968 |
| Verify JSON-LD VC | 2,887 | 7,312 | 2.53× | 4,110 | 1,540 | 6,954 | 3,184 |
| New service token | 968 | 1,792 | 1.85× | 12,234 | 5,864 | 16,515 | 12,916 |

## Variation across runs

These are the smallest and largest observations across the trials. The request counts exclude warm-up. The p99 columns give the range of the per-trial percentiles in microseconds.

| Request | Go requests | Rust requests | Go req/s | Rust req/s | Go p99 | Rust p99 |
|---|---:|---:|---:|---:|---:|---:|
| Status | 2,057,266 | 2,544,228 | 79,242–83,329 | 99,001–104,629 | 282–305 | 222–245 |
| Local did:web | 176,339 | 1,378,899 | 6,751–7,339 | 53,272–56,914 | 3,746–4,109 | 401–505 |
| Active token | 419,362 | 2,171,255 | 15,767–17,949 | 85,798–87,833 | 1,980–2,448 | 301–312 |
| Verify JWT VC | 82,483 | 836,322 | 3,265–3,328 | 32,058–34,814 | 6,573–6,681 | 775–1,038 |
| Verify JSON-LD VC | 71,175 | 184,296 | 2,733–2,910 | 7,115–7,730 | 6,816–7,378 | 2,581–3,325 |
| New service token | 23,819 | 45,048 | 912–975 | 1,773–1,835 | 16,394–18,147 | 12,529–13,136 |

## Startup and resident memory

| Server | Median startup, ms | Startup range, ms | Ready RSS, MiB | Loaded RSS, MiB |
|---|---:|---:|---:|---:|
| Go | 168.4 | 158.2–191.7 | 53.4 | 137.4 |
| Rust | 18.3 | 15.2–19.5 | 22.6 | 96.1 |

Startup spans process launch through the first successful internal `/status` check. The harness used 21 launches per server and polled at two-millisecond intervals after connection errors. Both binaries ran once before recording. Each launch used a new data directory and database.

Ready RSS is the median server resident set at readiness. Loaded RSS is the median of each trial's largest post-workload sample. The samples use `ps` and exclude the client. A transient memory peak between samples can be higher.

## Rust microbenchmarks

Criterion used 80 samples, a two-second warm-up and a five-second measurement target per case. Times include function calls and exclude test setup. The interval is Criterion's 95% confidence interval for the estimate.

| Operation | Time | Interval |
|---|---:|---:|
| Ed25519 | 38.89 µs | 38.82–38.97 µs |
| P-256 | 45.98 µs | 45.69–46.53 µs |
| P-384 | 166.69 µs | 166.49–166.90 µs |
| RSA-3072 PSS | 33.01 µs | 32.60–33.56 µs |
| PEX match | 231.58 ns | 230.96–232.32 ns |
| PEX miss | 78.58 ns | 78.43–78.75 ns |
| PEX selection and claims | 450.82 ns | 450.12–451.62 ns |
| Cached standard response | 368.38 ns | 368.10–368.67 ns |
| Cached extended response | 368.41 ns | 368.10–368.73 ns |
| Unknown token, in-memory SQLite | 19.82 µs | 19.71–19.96 µs |

JWS tests parse a compact token, verify the signature against a loaded public key and decode claims. PEX uses a compiled policy with three fields. The matching wallet has two signed credentials. The first fails the city filter. The miss case tests that credential alone. The cached token comes from the actual RFC 021 endpoint. For the SQL miss, each run reuses one randomly generated unknown token of the correct length.

## Method and limits

- Apple M1 Pro, 10 logical CPUs, 32 GiB RAM. Darwin 27.2.1 arm64.
- `go version go1.26.12 darwin/arm64` with the pinned Dockerfile flags and no overlay. `rustc 1.100.1 (20ddd0171 2026-11-25)` with the workspace release profile.
- Both servers used the same policy, filesystem keys, SQLite, development mode, two listeners and no internal bearer middleware. Both nodes used `http.log=nothing` and `verbosity=warn`. The processes wrote output to the null device. Rust still formatted internal audit events.
- The programs used their respective default session backends. Go keeps tokens and nonces in memory. Rust writes replay markers and encrypted token records to SQLite and caches introspection responses in memory. Both programs used SQLite for identity and credential data. Go also starts legacy components in its normal server process.
- 5 trials per server with alternating server order and rotating read workload order. Each workload used 12 persistent HTTP/1.1 connections on loopback. Each connection had one outstanding request. Warm-up lasted 1 s. Measurement lasted 5 s plus drain time.
- Status and DID reads used the public listener. The internal listener received RFC 7662 introspection of a real DPoP-bound service token and verification of two locally issued organization credentials. Credential checks used the node's own DID and no status list. No external network or TLS cost is included.
- The final workload in each trial requested a new DPoP-bound token with `Cache-Control: no-cache`. Two local subjects acted as the client and authorization server. The flow includes HTTP metadata and policy lookup subject to caching, wallet selection, a signed JWT presentation, verification, nonce storage and issuance. The client parsed each grant and checked that every access token was distinct, including during warm-up.
- Time covers writing the request through reading and checking the body. Histograms round up to one microsecond. There were 0 samples at or above the one-second bucket. An out-of-range p99 stops the client.
- This closed-loop load includes client costs. It measures latency under fixed concurrency and can understate queuing delays under sustained overload. These figures cannot predict performance on a remote network, a PostgreSQL deployment or another machine.

## Reproduction

From the repository root, build the pinned Go program and Rust release. The microbenchmark needs a Rust toolchain. The HTTP harness also needs Python 3.11 or later and Go. Raw trials, binary SHA-256 digests and Criterion estimates are in [measurements.json](benchmarks/measurements.json). To regenerate this document from those measurements alone, run `python3 scripts/bench_report.py --replay`.

```sh
scripts/oracle.sh
cargo build --locked --release -p nuts-node
cargo bench --locked -p nuts-auth --bench hot_paths -- --noplot
python3 scripts/benchmark.py
python3 scripts/bench_report.py
```
