# Nuts Node for Rust

This Rust implementation of the Nuts v6 node manages local `did:web` identities and resolves `did:web`, `did:jwk`, `did:key` and `did:x509`. The specification and the Go comparison binary both come from [v6.2.23](https://github.com/nuts-foundation/nuts-node/tree/v6.2.23), commit `9c3bc8e0a2ada88973399f3066d63590df229c6e`. The Rust executable runs without Go, Node.js or Docker.

The [compatibility matrix](SPEC_MATRIX.md) covers all 105 OpenAPI operations. The 69 in scope have Rust handlers. The other 36 belong to excluded APIs. The matrix lists the server flags, additional configuration keys, stricter checks and known differences. See the [test results](TEST_RESULTS.md) for what was exercised and the [benchmark report](BENCHMARKS.md) for measured performance.

**Use a new database and data directory.** There is no in-place migration from a Go node. The native integration tests cover SQLite and PostgreSQL. The original Docker Compose suites remain unverified. This project has no independent security audit or production deployment history.

## Build

Use a Rust toolchain with Cargo, a C compiler and CMake for the bundled cryptography and SQLite builds. The workspace declares Rust 1.90 and the 2024 edition. Use the checked-in lockfile. If a new rustup installation is missing from your shell path, run `. "$HOME/.cargo/env"` first.

```sh
rustup component add clippy rustfmt
cargo build --locked --release -p nuts-node
"${CARGO_TARGET_DIR:-target}/release/nuts-node" version
```

## Turbo performance

Use the portable release command above for CI and distribution. The optional `turbo` profile uses optimization level 3, fat LTO, one code generation unit, stripped symbols and abort on panic. The scripts add `-C target-cpu=native` only for the host target. A native executable can require CPU instructions unavailable on another machine. A panic terminates the process. SIGINT and SIGTERM still use graceful shutdown.

```sh
# Local build without profile feedback
scripts/build-turbo.sh

# Local build with profile feedback, using the test prerequisites below
rustup component add llvm-tools-preview
scripts/oracle.sh
scripts/build-pgo.sh
"${CARGO_TARGET_DIR:-target}/turbo/bin/nuts-node" version
NUTS_TEST_PROFILE=release NUTS_TEST_TURBO=1 scripts/integration.sh
```

The PGO script builds an instrumented server and runs all six HTTP workloads with the pinned Go fixtures. It also runs Criterion on the host. It merges the fresh profiles with the Rust toolchain’s `llvm-profdata`, weighting HTTP counters eight times as heavily as Criterion counters to limit the influence of tight loops. The profile filename includes its SHA-256 digest so Cargo rebuilds when training changes. The test command runs the selected executable in the process checks. Rust’s unit test harness uses the release profile with unwinding and the same Cargo features.

| Build variable | Default | Other settings |
|---|---|---|
| `NUTS_CPU` | `native` | A CPU from `rustc --print target-cpus` |
| `NUTS_ALLOCATOR` | `mimalloc` | `system` or `jemalloc`. The Cargo features `alloc-mimalloc` and `alloc-jemalloc` are mutually exclusive |
| `NUTS_SIMD_JSON` | `1` | `0` disables the `simd-json` feature. Only serialization of selected decoded values uses sonic-rs. Input validation always uses serde_json |

To reproduce the [benchmark report](BENCHMARKS.md), use a full checkout with the `v6.2.23-r1` tag and run `scripts/compare-r2.sh` on an otherwise idle host. The `build` stage compares the baseline, CPU and allocators. The `paths` stage measures individual code changes. The `allocators` stage repeats the allocator comparison with those changes. The `final` stage runs PGO, Criterion and the three-way HTTP comparison. Each stage reads its predecessors’ results in `${CARGO_TARGET_DIR:-target}/release-bench` or `NUTS_BENCH_DIR`. The final stage writes the report and raw data. Run `python3 scripts/bench_report.py --replay` to regenerate the report without running benchmarks.

The two credential workloads in that report verify one credential repeatedly, so they mostly measure a warm digest cache for JSON-LD. `python3 scripts/bench_pool.py --out pool.json` compares Go and Rust on 8,000 distinct credentials per format from 50 issuers, verified once, with skewed reuse, and repeated. It uses the same `ORACLE` and `RUST_NODE` binaries as the other scripts.

## Local check

Run the following commands from the repository root in a clean shell. Use free ports on the loopback interface. This example starts a development node without internal authentication, remote denylist downloads or external credentials. Use only disposable test data.

```sh
bin="${CARGO_TARGET_DIR:-target}/release/nuts-node"
work=$(mktemp -d)
"$bin" server --configfile= --datadir="$work" --strictmode=false \
  --url=http://localhost:8080 --pki.denylist.url= \
  --http.internal.address=127.0.0.1:8081 --http.public.address=127.0.0.1:8080
```

In a second shell at the repository root, create a subject, issue a credential and verify it. This example requires `curl` and `jq`.

```sh
bin="${CARGO_TARGET_DIR:-target}/release/nuts-node"
export NUTS_ADDRESS=http://127.0.0.1:8081 NUTS_TOKEN_FILE=/dev/null
"$bin" status
did=$("$bin" vdr create-did clinic --v2 | jq -er '.[0].id')
"$bin" vdr resolve "$did" --document
subject=$(jq -nc --arg id "$did" '{id:$id,organization:{name:"Test Clinic",city:"Delft"}}')
"$bin" vcr issue https://nuts.nl/credentials/v1 NutsOrganizationCredential "$did" "$subject" |
  jq -c '{verifiableCredential:.}' |
  curl -fsS -H 'Content-Type: application/json' --data-binary @- \
    "$NUTS_ADDRESS/internal/vcr/v2/verifier/vc" | jq -e '.validity == true'
```

The last command prints `true`. Stop the node with Ctrl+C. The directory named by `$work` holds the database and keys. Use the same directory and URL to resume. Remote `did:web` resolution requires HTTPS.

## Configure a deployment

The server reads `./config/nuts.yaml` by default. Set `NUTS_CONFIGFILE` or `--configfile` to use another file. Flags override environment variables, which override YAML. For example, `NUTS_HTTP_INTERNAL_ADDRESS` sets `http.internal.address`. The `config` command prints redacted settings. Server startup performs full validation.

This example assumes a local TLS reverse proxy, a protected internal client and a fresh PostgreSQL database. Supply the actual public name, absolute paths and credentials for the installation. Set `NUTS_STORAGE_SQL_CONNECTION` through the service's secret store. Use a PostgreSQL URL with `sslmode=verify-full` and an appropriate `sslrootcert` for TCP connections. The driver also accepts `sslcert` and `sslkey` for client authentication.

```yaml
strictmode: true
url: https://node.example.nl
datadir: /var/lib/nuts
didmethods: [web]
loggerformat: json
http:
  internal:
    address: "127.0.0.1:8081"
    auth:
      type: token_v2
      authorizedkeyspath: /etc/nuts/authorized_keys
      audience: clinic-node
  public:
    address: "127.0.0.1:8080"
  log: metadata
httpclient:
  timeout: 10s
crypto:
  storage: sql
storage:
  sql:
    maxconnections: 16
policy:
  directory: /etc/nuts/policy
discovery:
  definitions:
    directory: /etc/nuts/discovery
  client:
    refreshinterval: 10m
auth:
  authorizationendpoint:
    enabled: false
```

- Terminate public TLS at the proxy. Forward only the public listener, including the well-known paths. Keep the internal listener private. The public listener exposes `/status` and `/status/diagnostics`. The internal listener also exposes `/health` and `/metrics`. These monitoring routes do not require a bearer token.
- Protect internal application routes with `token_v2`. Give each OpenSSH public key an issuer comment. The token must use the associated SSH SHA-256 fingerprint or JWK thumbprint as `kid`. Supply a UUID `jti`, `iss` matching the key comment, `sub`, `aud`, `iat`, `nbf` and `exp`. Use short lifetimes. Pass the compact token to the CLI in a restricted file with `--token-file`. Without that option the CLI checks `~/.nuts-client.cfg`.
- Keep the data directory private. The default development store is `sqlite.db`. The `fs` key backend writes private PEM files under `crypto/`. The `sql` backend encrypts keys and stores its local wrapping key in `crypto/sql.wrapping-key`. Back up the database and matching key material together. Protect the backup separately. Every replica must have the same public URL, configuration and keys. Synchronize the database and application clocks. A lost wrapping key prevents recovery.
- Use the default signed denylist in service. Review `pki.softfail` and `pki.maxupdatefailhours` against availability requirements. With soft failure disabled, requests that need a missing revocation list can fail during the first refresh. Monitor `/health` for stale PKI data. See the matrix for CRL and TLS behavior.
- Put scope-to-wallet Presentation Exchange mappings in JSON files in the policy directory. The pinned [example mapping](https://github.com/nuts-foundation/nuts-node/blob/v6.2.23/e2e-tests/oauth-flow/rfc021/node-A/presentationexchangemapping.json) is a test policy. Restrict trusted issuers and fields for the application. The optional `policy.url` extension uses a guarded GET with a `scope` parameter.
- Install JSON Discovery definitions in the configured directory. Set `discovery.server.ids` to the service IDs to host. The server requires a matching definition for each ID. Register local subjects through `/internal/discovery/v1`.
- Enable `auth.authorizationendpoint.enabled` on both participants for browser flows. For node-to-node OpenID4VCI, configure `node-http-services-baseurl` on each DID and the dedicated TLS trust store and client identity. The `offer` example can initiate an offer for an issued credential with the serving issuer's configuration and data directory. The example's `json` output contains a one-use grant. Keep it private.
- Set `tracing.endpoint` to the OTLP HTTP collector host and port. The exporter uses HTTPS and `/v1/traces` by default. Set `tracing.servicename` per deployment. Audit events omit query strings, credentials, request bodies and path parameters.

## Architecture

| Crate | Responsibility |
|---|---|
| `nuts-core` | Configuration, JSON limits, error responses, guarded HTTP and shared public cache |
| `nuts-storage` | SQL pools, transaction boundaries, schema migrations, sessions and key-value storage |
| `nuts-crypto` | Key backends, JWK, JWS, JWE, DPoP and sealed records |
| `nuts-pki` | Certificate validation, CRLs, signed denylist and rustls client profiles |
| `nuts-vdr` | Subject history, verification relationships, service references, DID hosting and resolution |
| `nuts-vcr` | Issuance, wallet, registry, verification, status lists, JSON-LD, PEX and OpenID4VCI |
| `nuts-discovery` | Registration, server deltas, client synchronization, renewal and search |
| `nuts-auth` | OAuth, IAM, browser wallets, policy, DPoP-bound tokens and introspection |
| `nuts-http` | Listener isolation, internal authentication, audit, monitoring and request limits |
| `nuts-node` | CLI, composition, telemetry and graceful shutdown |

All workspace crates forbid unsafe Rust. Third-party dependencies include native code. The node uses rustls for TLS. The release executable contains no test drivers.

## Verify

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace --all-targets
scripts/integration.sh
```

The full native test command builds the exact Go reference and the test drivers. It creates a private PostgreSQL cluster on a Unix socket and stops it on exit. Run as an unprivileged user. The [test report](TEST_RESULTS.md) lists the prerequisites, environment variables, test-only trust configuration and suite adaptations.

To regenerate the matrix, run `scripts/oracle.sh`, `cargo build --locked -p nuts-node` and `python3 scripts/matrix.py`. Use `python3 scripts/matrix.py --check` to check for drift. Both commands start temporary Go and Rust nodes for the live status columns. The checkout must be clean and resolve to the pinned commit.

## License and attribution

See [COPYING](COPYING). The six embedded JSON-LD contexts and the protocol fixtures come from the pinned upstream tree. The registry phonetics implementation also uses a character mapping derived from go-diacritics. See the [MIT notice](licenses/Regis24-MIT.txt).
