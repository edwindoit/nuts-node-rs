# Verification report

These results apply to the pinned [Nuts Node v6.2.23](https://github.com/nuts-foundation/nuts-node/tree/v6.2.23) commit `9c3bc8e0a2ada88973399f3066d63590df229c6e`. The reference checkout was read-only. The build checked the tag, HEAD, work tree and Go module checksums. The native tests used real node processes and databases on one macOS arm64 host.

**The original container suites were blocked.** This host had no Docker client or daemon. The 16 attempted scripts or database variants stopped at the Docker command with exit status 127. No container suite is counted as a pass. The tables separate direct HTTP tests from upstream shell assertions run with local infrastructure.

## Build and contract checks

| Check | Result |
|---|---|
| Rust format and Clippy | Passed with all workspace targets and warnings denied |
| Rust unit and integration tests | 63 passed by default. All 5 tests requiring database or reference fixtures passed separately. 68 in total |
| Criterion | Ten cases passed. [Benchmarks](BENCHMARKS.md) gives the measured timings |
| TLS dependency tree | No OpenSSL or native-tls package in the normal workspace dependency graph |
| Generated inventory | All 105 OpenAPI operations and 105 Go configuration entries classified |
| Internal and public HTTP | 69 in-scope operations compared on both listeners, with both nodes using SQLite and then both using PostgreSQL |
| CLI and configuration | 44 shared settings with documented normalization and two Rust options. YAML, environment, flags, redaction and cross-client use passed |
| Invalid HTTP requests | 240 malformed request cases passed without changing application state or terminating either listener |

For each database, 64 of 69 minimal requests matched the reference status, media type and normalized top-level fields. Rust rejected the other five with HTTP 400. These were empty trust and untrust requests, empty service creation and update, and an incomplete service token request. The [compatibility matrix](SPEC_MATRIX.md) records these differences. A match for one request does not establish parity for every input or byte.

## Upstream suites

Each row refers to a path under [e2e-tests](https://github.com/nuts-foundation/nuts-node/tree/v6.2.23/e2e-tests). “All pairs” covers Go to Go, Rust to Rust and both mixed directions. The original OpenID4VP script disables the root web DID scenario. The RFC 021 driver also lists MySQL and SQL Server. Those two databases are outside the requested backends and were not run.

| Suite | Original | Native result and scope |
|---|---|---|
| `ops/create-subject` | Blocked | Pinned assertions passed on Go and Rust |
| `ops/key-rotation` | Blocked | Excluded. The script rotates a legacy DID with v1 commands, didman and DAG synchronization |
| `discovery` | Blocked | Pinned registration and search assertions passed for all pairs with SQLite and both mixed directions with a PostgreSQL server |
| `oauth-flow/rfc021` | Blocked on SQLite and PostgreSQL | Pinned authorization, introspection, resource access, trace and revocation assertions passed for all pairs on both databases |
| `oauth-flow/openid4vp` | Blocked | The `didweb-user` script passed for all pairs on SQLite |
| `oauth-flow/didx509` | Blocked | Pinned assertions passed on both nodes using an independently signed PS256 credential with the fixture certificate and an ES256 holder |
| `oauth-flow/statuslist2021` | Blocked | Pinned assertions passed on Go and Rust |
| `oauth-flow/rfc002` | Blocked | Excluded. Requires auth/v1 contracts |
| `openid4vci/issuer-initiated` | Blocked | The script depends on Golden Hammer and network transaction counts. The web variant passed with two issuers, including the credential count checks on SQLite and PostgreSQL |
| `openid4vci/network-issuance` | Blocked | Excluded DAG transport. Direct issuer and wallet tests passed in both directions |
| `denylist/defaults`, `denylist/github` | Both blocked | The original listeners require gRPC. The pinned allowed and denied certificates, CRL fixtures and signed denylist passed separately. No live GitHub feed was required |
| `storage/backup-restore` | Blocked | The original restores BBolt. Native backups and restores passed with both key backends on SQLite and PostgreSQL |
| `storage/redis`, `storage/vault` | Both blocked | External backends and legacy calls are outside the build. SQL session and key persistence passed independently |

### Test adaptations

- [upstream.py](scripts/upstream.py) reads the pinned scripts into temporary directories. It replaces Compose lifecycle steps, ports, database provisioning and port escaping in DID parameters. It runs the shell assertions with Bash and real HTTP requests. It uses local random bytes for trace IDs and signs the X.509 fixture locally in place of the unpinned toolkit image.
- [resource.mjs](scripts/resource.mjs) loads the tag's original `scripts/oauth2.js` in Node.js. The adapter implements its request and subrequest interfaces and sends introspection and DPoP requests to the running node. This does not test the Nginx server itself.
- [collector.go](scripts/oracle-ca/collector.go) receives OTLP spans and serves the subset of the Jaeger query API that the pinned assertions use. The checks include cross-process parent IDs and database instrumentation. Rust uses `sqlx.query` in place of `gorm.Query`.
- Ordinary reference checks and HTTP timings use the Go binary built by [oracle.sh](scripts/oracle.sh). For HTTPS interop, [tls.sh](scripts/tls.sh) builds a second copy with a Go overlay. It adds a temporary loopback CA to the test transport on macOS. No host trust settings change. The TLS proxy terminates HTTPS on ephemeral ports and forwards requests to the public listener. Signatures, certificate verification and normal protocol handlers remain active.
- Go normally triggers offers through the excluded network. [issuer.go](scripts/oracle-ca/issuer.go) starts the pinned system and calls its `OfferCredential` method. The Rust [offer example](crates/nuts-node/examples/offer.rs) uses the matching library entry point. Grant exchange, holder proof, transfer and persistence use the node endpoints.

## Additional native checks

| Area | Verified behavior |
|---|---|
| Cryptography | Go and Rust JWT, embedded and detached JWS signatures checked independently for Ed25519, P-256, P-384 and RSA-PSS. Both directions passed 54 explicit JWE combinations, default DID and KID encryption and altered authentication tags |
| Internal access | Twelve SSH and JWK combinations per implementation, invalid claims, wrong audience, altered signatures and listener isolation |
| DID resolution | HTTPS web DID exchange in both directions. Local lifecycle, 14 service ID cases, concurrent creation, key persistence, DID key and JWK resolution. For 41 signed X.509 cases, 39 results matched. Rust also rejected a SHA-1 CA pin and an incorrect certificate thumbprint |
| Credentials | JWT and linked-data issuance, wallet import, presentation, signature failure and StatusList2021 revocation passed in both directions. The registry comparisons included 36 queries per tested pairing and trust order |
| Presentation Exchange | 140 comparisons with the tag's Go library. Selection, submission, field projection, malformed definitions, nested requirements and size limits passed |
| OpenID4VCI | Organization wallet and authorization registry offers passed in both directions. Separate tests covered mTLS, delegated authorization code issuance, challenge rotation, stale proofs, wrong holder and concurrent redemption |
| Discovery | Signed registrations, polling, seed change, expiry, revocation, retraction, automatic renewal and two-client concurrency. A stalled service did not stop polling another service |
| IAM | JWT and linked-data evidence, employee claims, Bearer and DPoP, proof replay, standard and extended introspection, PKCE, transient user wallets and restart during authorization. The external policy extension rejected invalid and withdrawn policies |
| Operations and persistence | SQLite and PostgreSQL restart and restore tests, shared-state races across two processes, expiry while queued for a connection, wrong key detection, token evidence confidentiality, OTLP redaction and listener separation |
| Transport | Reserved and denied IP ranges, no redirects, cache expiry and concurrent fetches, signed denylist and CRL checks. The strict PostgreSQL test used a loopback mTLS terminator forwarding to the actual database socket. Invalid host, CA and missing client identity failed |

## Reproduce

Tested with Rust 1.100.1, Go 1.26.12, PostgreSQL 16.11, Python 3.15.2, PyYAML 6.0.4, Node.js 26 and jq 1.7.1. Install Git, Bash, curl, a C toolchain and CMake. The harness requires Python 3.11 or later with assertions enabled. Use a user account that can run `initdb`. On the first run the build needs access to GitHub and language package registries.

```sh
rustup component add clippy rustfmt
scripts/integration.sh
```

The runner uses `pg_config --bindir` by default. Set `NUTS_TEST_PG_TOOLS` to an absolute path for another PostgreSQL installation. The script creates an isolated socket directory, initializes a test cluster with no TCP listener and removes the cluster on exit. It rebuilds the Go tools, checks the generated matrix and runs [verify.sh](scripts/verify.sh) including the fixture-dependent tests. Running `cargo test --locked --workspace` alone leaves 5 tests for the fixture runner.

The default reference location is `/tmp/nuts-node-v6.2.23`. Set `REF` to use an existing clean checkout of the exact tag. Use an absolute `NUTS_TOOLS` path to retain the Go drivers between runs. Keep test keys, databases and logged protocol material out of source control.

These checks do not establish compatibility with existing Go data directories, external KMS backends, legacy network traffic or a production proxy configuration. The [benchmark report](BENCHMARKS.md) covers a separate local workload with release binaries.
