# Verification report

These results apply to the pinned [Nuts Node v6.2.23](https://github.com/nuts-foundation/nuts-node/tree/v6.2.23) commit `9c3bc8e0a2ada88973399f3066d63590df229c6e`. The reference checkout was read-only. The build checked the tag, HEAD, work tree and Go module checksums. The native tests used real node processes and databases on one macOS arm64 host.

**The original container suites were blocked.** This host had no Docker client or daemon. The 19 attempted scripts or database variants stopped at the Docker command with exit status 127. No container suite is counted as a pass. The tables separate direct HTTP tests from upstream shell and Go assertions run with local infrastructure.

## Build and contract checks

Release 1 passed the native suite in debug and release builds. A clean debug rebuild reproduced all 171 process checks. The archived [Release 1 measurements](benchmarks/measurements-r1.json) record the original binary digests.

Release 2 passed the full native suite with both the portable and PGO turbo builds. Each run used SQLite and a new PostgreSQL cluster. All 171 process checks passed in each run, including repeated checks with different peers and databases. The turbo process tests used the same executable as the [three-way benchmark](benchmarks/measurements-r2.json), with SHA-256 `24311992c6da7e7e4a27b9a6fe91c347d27d2f6cc1691ee162973da8e3004c1b`. This executable uses `panic=abort`. Both SIGTERM and SIGINT exited successfully, and the server could resolve the previously created DID after restart.

The Rust test harness uses the release profile with unwinding. The turbo run enabled `alloc-mimalloc` and `simd-json`. All 68 original Rust tests passed. The six additional tests cover byte-exact JSON encoding, compact storage of cached token bodies, JSON-LD signature revalidation on cache hits, rollback of grouped claims, expiry and duplicate handling under contention, and the remaining lease time after delayed discovery acquisition.

| Check | Result |
|---|---|
| Rust format and Clippy | Passed with all workspace targets and warnings denied |
| Rust unit and integration tests | 69 passed by default. All 5 tests requiring database or reference fixtures passed separately. 74 in total |
| Criterion | 10 portable checks and 16 turbo checks passed. The six extra checks compare two encoders on three payloads. [Benchmarks](BENCHMARKS.md) gives the measured timings |
| Unsafe code | All 18 workspace targets declare `#![forbid(unsafe_code)]`. The workspace lint also forbids unsafe code |
| TLS dependency tree | No OpenSSL or native-tls package in the workspace graph with all features enabled |
| Generated inventory | All 105 OpenAPI operations and 105 Go configuration entries classified |
| Internal and public HTTP | 69 in-scope operations compared on both listeners, with both nodes using SQLite and then both using PostgreSQL |
| Legacy HTTP surface | All 36 excluded operations returned HTTP 404 on both Rust listeners with each database |
| CLI and configuration | 44 shared settings with documented normalization and two Rust options. YAML, environment, flags, redaction and cross-client use passed |
| Invalid HTTP requests | 240 malformed request cases passed without changing application state or terminating either listener |

For each database, 64 of 69 minimal requests matched the reference status, media type and normalized top-level fields. Rust rejected the other five with HTTP 400. These were empty trust and untrust requests, empty service creation and update, and an incomplete service token request. The [compatibility matrix](SPEC_MATRIX.md) records these differences. A match for one request does not establish parity for every input or byte.

## Upstream suites

Each row refers to a path under [e2e-tests](https://github.com/nuts-foundation/nuts-node/tree/v6.2.23/e2e-tests). “All pairs” covers Go to Go, Rust to Rust and both mixed directions. The original OpenID4VP script disables the root web DID scenario. The operations runner skips key rotation. We attempted that script separately. The RFC 021 driver also lists MySQL and SQL Server. Those two databases are outside the requested backends and were not run.

| Suite | Original | Native result and scope |
|---|---|---|
| `ops/create-subject` | Blocked | Pinned assertions passed on Go and Rust |
| `ops/key-rotation` | Blocked | Excluded. The script rotates a legacy DID with v1 commands, didman and DAG synchronization |
| `discovery` | Blocked | Pinned registration and search assertions passed for all pairs on both databases |
| `oauth-flow/rfc021` | Blocked on SQLite and PostgreSQL | Pinned authorization, introspection, resource access, trace and revocation assertions passed for all pairs on both databases |
| `oauth-flow/openid4vp` | Blocked | The `didweb-user` script passed for all pairs on both databases |
| `browser/openid4vp_employeecredential` | Blocked | The pinned Go client and all organization and employee assertions passed for all pairs on both databases with an HTTPS redirect client |
| `browser/rfc019_selfsigned` | Excluded | Uses v1 authentication, didman and v1 DID creation |
| `clustering/redis`, `clustering/memcached` | Both blocked | The application assertions passed on both databases with Go and Rust clients and two Rust processes sharing SQL sessions. Neither external session backend was tested |
| `oauth-flow/didx509` | Blocked | Pinned assertions passed on both nodes using an independently signed PS256 credential with the fixture certificate and an ES256 holder |
| `oauth-flow/statuslist2021` | Blocked | Pinned assertions passed on Go and Rust |
| `oauth-flow/rfc002` | Blocked | Excluded. Requires auth/v1 contracts |
| `openid4vci/issuer-initiated` | Blocked | The script depends on Golden Hammer and network transaction counts. The web variant passed with two issuers, including the credential count checks on SQLite and PostgreSQL |
| `openid4vci/network-issuance` | Blocked | Excluded DAG transport. Direct issuer and wallet tests passed in both directions |
| `denylist/defaults`, `denylist/github` | Both blocked | The original listeners require gRPC. The pinned allowed and denied certificates, CRL fixtures and signed denylist passed separately. No live GitHub feed was required |
| `storage/backup-restore` | Blocked | The original restores BBolt. Native backups and restores passed with both key backends on SQLite and PostgreSQL |
| `storage/redis`, `storage/vault` | Both blocked | External backends and legacy calls are outside the build. SQL session and key persistence passed independently |
| `migration` | Excluded | Imports a v5 DAG and VDR v1 history and uses didman |
| `nuts-network` | Excluded | Direct WAN, private transactions, TLS offloading and pass-through, gossip and overflow all require the v5 network |

### Test adaptations

- [upstream.py](scripts/upstream.py) reads the pinned scripts into temporary directories. It replaces Compose lifecycle steps, ports, database provisioning and port escaping in DID parameters. It runs the shell assertions with Bash and real HTTP requests. It uses local random bytes for trace IDs and signs the X.509 fixture locally in place of the unpinned toolkit image.
- [employee.py](scripts/employee.py) compiles temporary copies of the tag's Go employee test, client helper and issuance helper. It substitutes loopback addresses and [a Go client with a cookie jar](scripts/employee/redirect.go) for Chrome navigation. The client verifies the temporary CA, the origins of four redirects and the final application URI. The test retains the original token and field assertions and the `zorgtoepassing` policy. It does not check browser-specific cookie rules.
- In the two clustering scripts the primary issues the token. The other process uses the same keys, public URL and SQL database for introspection and DPoP validation. The tests use the original clustering policy and Discovery definition.
- [vdr.py](scripts/vdr.py) also checks root web DID hosting. The subject API creates tenant DIDs only. The test renames a fresh tenant to a root identity in a disposable offline SQLite database and checks all foreign keys. Each server hosts its own root, signs a credential verified by its peer and stops serving the document after deactivation.
- [resource.mjs](scripts/resource.mjs) loads the tag's original `scripts/oauth2.js` in Node.js. The adapter implements its request and subrequest interfaces and sends introspection and DPoP requests to the running node. This does not test the Nginx server itself.
- [collector.go](scripts/oracle-ca/collector.go) receives OTLP spans and serves the subset of the Jaeger query API that the pinned assertions use. The checks include cross-process parent IDs and database instrumentation. The adapter reads the 1,000 ms export interval for each node from the pinned Compose file. The first optimized run missed the trace deadline with the SDK default. Restoring the fixture interval fixed the timing. The original polling limit and span assertions stayed in place. Rust uses `sqlx.query` in place of `gorm.Query`.
- Ordinary reference checks and HTTP timings use the Go binary built by [oracle.sh](scripts/oracle.sh). For HTTPS interop, [tls.sh](scripts/tls.sh) builds a second copy with a Go overlay. It adds a temporary loopback CA to the test transport on macOS. No host trust settings change. The TLS proxy terminates HTTPS on ephemeral ports and forwards requests to the public listener. Signatures, certificate verification and normal protocol handlers remain active.
- Go normally triggers offers through the excluded network. [issuer.go](scripts/oracle-ca/issuer.go) starts the pinned system and calls its `OfferCredential` method. The Rust [offer example](crates/nuts-node/examples/offer.rs) uses the matching library entry point. Grant exchange, holder proof, transfer and persistence use the node endpoints.

## Additional native checks

| Area | Verified behavior |
|---|---|
| Cryptography | Go and Rust JWT, embedded and detached JWS signatures checked independently for Ed25519, P-256, P-384 and RSA-PSS. Both directions passed 54 explicit JWE combinations, default DID and KID encryption and altered authentication tags |
| Internal access | Twelve SSH and JWK combinations per implementation, invalid claims, wrong audience, altered signatures and listener isolation |
| DID resolution | HTTPS web DID exchange in both directions on both databases. Local lifecycle, 14 service ID cases, concurrent creation, key persistence, DID key and JWK resolution. For 41 signed X.509 cases, 39 results matched. Rust also rejected a SHA-1 CA pin and an incorrect certificate thumbprint |
| Credentials | JWT and linked-data issuance, wallet import, presentation, signature failure and StatusList2021 revocation passed in both directions on both databases. The registry comparisons included 36 queries per tested pairing and trust order |
| Presentation Exchange | 140 comparisons with the tag's Go library. Selection, submission, field projection, malformed definitions, nested requirements and size limits passed |
| OpenID4VCI | Organization wallet and authorization registry offers passed in both directions with HTTPS on SQLite and with required mutual TLS on PostgreSQL. Separate tests covered mTLS, delegated authorization code issuance, challenge rotation, stale proofs, wrong holder and concurrent redemption |
| Discovery | Signed registrations, polling, seed change, expiry, revocation, retraction, automatic renewal and two-client concurrency. A stalled service did not stop polling another service |
| IAM | JWT and linked-data evidence, employee claims, Bearer and DPoP, proof replay, standard and extended introspection, PKCE, transient user wallets and restart during authorization. The encrypted browser session test restarts the server four times and the client twice on each database. The external policy extension rejected invalid and withdrawn policies |
| Operations and persistence | SQLite and PostgreSQL restart and restore tests, shared-state races across two processes, expiry while queued for a connection, wrong key detection, token evidence confidentiality, OTLP redaction and listener separation |
| Transport | Reserved and denied IP ranges, no redirects, cache expiry and concurrent fetches, signed denylist and CRL checks. The strict PostgreSQL test used a loopback mTLS terminator forwarding to the actual database socket. Invalid host, CA and missing client identity failed |

## Reproduce

Tested with Rust 1.100.1, Go 1.26.12, PostgreSQL 16.11, Python 3.15.2, PyYAML 6.0.4, Node.js 26 and jq 1.7.1. Install Git, Bash, curl, a C toolchain and CMake. The harness requires Python 3.11 or later with assertions enabled. Use a user account that can run `initdb`. On the first run the build needs access to GitHub and language package registries.

```sh
rustup component add clippy rustfmt
scripts/integration.sh
NUTS_TEST_PROFILE=release scripts/integration.sh

# After building the host-specific executable as described in README.md
NUTS_TEST_TURBO=1 NUTS_TEST_PROFILE=release scripts/integration.sh
```

The release run checks the optimized test targets, server and example. The runner uses `pg_config --bindir` by default. Set `NUTS_TEST_PG_TOOLS` to an absolute path for another PostgreSQL installation. The script creates an isolated socket directory, initializes a test cluster with no TCP listener and removes the cluster on exit. It rebuilds the Go tools, checks the generated matrix and runs [verify.sh](scripts/verify.sh) including the fixture-dependent tests. Running `cargo test --locked --workspace` alone leaves 5 tests for the fixture runner.

The default reference location is `/tmp/nuts-node-v6.2.23`. Set `REF` to use an existing clean checkout of the exact tag. Use an absolute `NUTS_TOOLS` path to retain the Go drivers between runs. Keep test keys, databases and logged protocol material out of source control.

These checks do not establish compatibility with existing Go data directories, external KMS backends, legacy network traffic or a production proxy configuration. The [benchmark report](BENCHMARKS.md) covers a separate local workload with release binaries.
