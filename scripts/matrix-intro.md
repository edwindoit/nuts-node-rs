# Nuts v6.2.23 compatibility

The reference is [nuts-foundation/nuts-node v6.2.23](https://github.com/nuts-foundation/nuts-node/tree/v6.2.23) at `9c3bc8e0a2ada88973399f3066d63590df229c6e`. Docker was unavailable. The live checks used a local Go build with the toolchain and flags from the tag's Dockerfile.

[HTTP operations](#operations) · [Server options](#server-options) · [Test results](TEST_RESULTS.md) · [Benchmarks](BENCHMARKS.md)

## CLI and configuration

The CLI supports `server`, `config`, `status`, `vdr create-did --v2`, `vdr resolve` and the VCR commands for issue, trust, untrust and listing trusted or untrusted issuers. Client commands read the address, timeout, token and token file from flags or the environment. The client can read `~/.nuts-client.cfg`.

Subject creation defaults to v2 and rejects legacy controller and key options. Resolution uses the v2 API and honors the document and metadata selectors. Issuance defaults to private web credentials with no network publication. It enables StatusList2021 when no expiry is set. Public visibility and publication are rejected.

Shell completion, `crypto fs2vault`, network, didman and v1-only VDR commands are omitted. The Rust binary adds `version`.

Server precedence is flags, then `NUTS_*` environment entries, then YAML and finally defaults. The config command prints supported options with secrets redacted. Unknown YAML and command line keys fail. Environment variables outside the implemented set are ignored, except for unknown internal authentication settings which fail.

Duration options use Go units from ns to h with compound and decimal values up to 24 hours. HTTP timeouts must be positive. The public URL must have an explicit scheme. Strict mode requires a public HTTPS domain, SQL connection and key backend.

## Storage

This implementation uses new databases. It consolidates the 11 pinned Goose migrations into a portable baseline, then adds SQL sessions, encrypted keys, indexes and trust records. It does not import an existing Go database. Use separate data directories.

The default SQLite file is created with mode 0600 under a private directory on Unix. Existing files retain their permissions. The node accepts the pinned SQLite URI, rw and rwc file modes and single-connection memory mode. It enforces WAL, foreign keys and a five-second busy timeout for files. With a pool size above one, a file database reserves one connection for queued writes. The other connections are read-only. It rejects read-only, immutable and unknown URI options.

PostgreSQL takes a postgres or postgresql URL. The Rust option `storage.sql.maxconnections` sets the pool size from 1 to 1024, with a default of 16.

The Rust SQL key backend binds a database to its local wrapping key. Nodes sharing that database must share that key. The startup check rejects a missing or incorrect key before serving requests.

Single-use protocol nonces use an atomic SQL insert. Session reads and state changes check expiry after database waits. Rotation requires a live grant according to both the node and database clocks. Keep these clocks synchronized.

## HTTP and operations

The listener split follows `http/engine.go`. The public interface includes status and diagnostics. Only internal application routes use the authorized_keys middleware.

Each listener accepts up to 1,024 connections and 512 active requests. Excess streams receive 503. Requests have a 2 MiB body limit and a 35-second processing timeout. Protocol JSON rejects duplicate properties, more than 65,536 values or nesting beyond 64 levels. Headers have a 32 KiB limit. HTTP/1 uses a ten-second header deadline. HTTP/2 allows 32 streams per connection. Socket I/O and connection draining have a 40-second timeout.

Structured audit events omit query strings and path captures. Authenticated internal bearer tokens remain reusable until expiry. An unauthenticated request for an internal route on the public port gets a 404 even when internal token authentication is active. Go returns 401 before routing in that case.

Minimal requests to the pinned operations have five intentional differences in response status. Empty trust and untrust requests get 400 instead of 204. Writing an empty service gets 400 instead of 200 on both create and update. A service access token request without a scope or authorization server gets 400 before metadata retrieval. Go returns 500. The live contract checks compare status, media type and top-level keys, allowing for generated subject identifiers and the missing legacy network diagnostics. Problem text is not byte-identical.

Diagnostics count distributed, issued and wallet credentials independently. The DID count is for web documents and the revocation count covers StatusList2021 entries. Go counts legacy store entries in those two fields. Legacy conflict and network fields are absent. The process metrics on Linux and macOS include CPU time and file descriptors. Metrics also include scrape counts, HTTP totals and latency, SQL pool use, version and uptime. There are no Go runtime metrics.

W3C trace context is extracted on inbound requests. The client propagates `traceparent`, omits baggage and uses the span name `http-client`. Database spans use `sqlx.query` in place of Go's `gorm.Query`. They report the database engine and operation without query text or parameters.

The first low-volume OTLP batch can take two configured intervals on the Rust async exporter. In the local check, the first traces arrived after about 10 seconds on Rust and 5 seconds on Go with default settings. The RFC 021 fixture sets `OTEL_BSP_SCHEDULE_DELAY=1000` on both servers. The same check then took about 2 seconds on Rust and 1 second on Go. Allow for this startup delay when checking a newly started node.

## Cryptography and PKI

DPoP checks the scheme and port. The bare host and URI form from the v6 Nginx module implies HTTPS. Proofs have a 60-second window plus bounded clock skew. The node blocks link-local metadata in every mode. Local development permits HTTP and loopback. Private address ranges require an explicit CIDR grant. HTTP redirects and proxy environment variables are disabled.

RSA operations use AWS-LC, TLS uses rustls. The signed denylist is checked after the standard TLS verifier. The node checks direct DER CRLs on did:x509 chains and after TLS authentication with an available issuer. Distribution points use a guarded client without client identity. Strict mode requires HTTPS. Complete lists are verified before atomic replacement. Delta and indirect CRLs are unsupported.

TLS callbacks schedule refreshes in the background. With softfail disabled an initial handshake that needs a missing list fails until a refresh succeeds. A known revocation always denies access, even if a refresh fails. An established HTTP connection is not terminated on a list update. TLS session resumption is disabled.

The crypto endpoints support EdDSA, ES256, ES384 and PS256 signing. The pinned web subject API creates signing keys only. JWE needs a key agreement relationship. The defaults are ECDH-ES+A256KW and RSA-OAEP-256 with A256GCM. Explicit choices include ECDH-ES, ECDH-ES+A128KW, RSA-OAEP-384 and RSA-OAEP-512. GCM and CBC-HMAC content encryption support 128, 192 and 256-bit AES. Compression, RSA1_5, SHA-1 OAEP and A192KW are unsupported.

The Rust client binds apu and apv to the ECDH key derivation. The pinned Go decryptor accepts both. Its encryptor can produce undecryptable output when they are set.

The TLS test harness creates a temporary CA and loopback reverse proxy. Go on macOS uses the system trust store. The interop build adds that CA only to the Go test transport with a build overlay. The source checkout, operating system trust and signature checks remain unchanged. Other reference tests use the unmodified Go binary.

## DID resolution and hosting

Local subjects use one web DID. The public routes are `/iam/{id}/did.json` and `/.well-known/did.json`. The latter returns 404 if the root has no document. Only web subjects support local writes.

Service IDs follow the tagged node’s sorted JSON and binary64 number formatting. Use a string for numeric identifiers that must retain all integer digits. Updates and deletes match the URI fragment, so include the encoded `#` in the path parameter.

Resolution supports web, key, jwk and x509. The x509 resolver checks the protected x5c chain, the pinned CA fingerprint and any subject or SAN selectors. A pin can name the intermediate or root CA. The server verifies all policy clauses against the certificate. Only the last clause of a repeated group can supply credential claims. Literal plus and at signs in DID components require percent encoding. Rust rejects SHA-1 CA fingerprints and an incorrect protected x5t#S256. Go accepts both. Weak keys, malformed services and unknown methods return 4xx.

Credential signatures support the seven v6 IAM algorithms. RS512 is reserved for internal token authentication. Stateless verification accepts RSA did:jwk issuers longer than 370 bytes. JWT credential and presentation times are checked without skew at the effective verification time. A `did:jwk` credential may omit its key ID. A `did:jwk` presentation needs a key ID and accepts the bare DID as the key with fragment zero. A missing presentation key ID returns a negative verification result. Go returns 500 for this case. Writes enforce the pinned SQL widths of 370 bytes for issuer and subject, 415 for credential ID and 100 for type.

The DID resolver accepts up to 1 MiB within five seconds or the shorter configured HTTP deadline. Public DID documents, OAuth authorization server metadata and verified status lists share the `http.cache.maxbytes` budget. Zero disables this cache. Concurrent reads share a fetch. Cache lifetime uses shared cache directives and response age, capped at five minutes for DID documents and OAuth metadata and one minute for status lists.

Go caps its transport cache at an hour and can use older status lists on refresh failure. Rust treats cookie, varying, private and no-cache responses as uncacheable. Invalid responses never populate the cache. Grants and request objects always use separate single-use storage. Internal paths accept fully encoded DID parameters as well as Go's original form.

## Credentials and presentations

Credential proofs use JWT or JsonWebSignature2020 with JSON-LD expansion, URDNA2015 and detached JWS. The six built-in documents come from the tag's `vcr/assets/assets/contexts`. The loader accepts additional mapped documents and explicitly allowed remote URLs. Graph size, ambiguity and nesting are limited.

Undefined fields and empty sets in linked data are rejected. The pinned empty authorization resources list is accepted on the wire and removed before matching. An empty set can otherwise pass a JSONPath presence test without contributing to the signed graph. A compact JWT inside a linked-data VP expands to a graph that omits its token bytes in the Go normalizer. These credentials therefore require a JWT presentation.

Status list downloads require an authenticated matching issuer and subject, with bounded decompression and at most 60 seconds of cache lifetime. Unavailable status checks fail closed.

Issuer searches return the pinned status reason and Unix epoch for a revoked credential. Wallet searches return the Go zero date and omit the reason. These are compatibility values. The SQL issuer record retains the actual revocation time.

### Registry and trust

Local issuer, wallet and distributed registry views are separate. Registry search expands JSON-LD with the configured document loader and indexes the expanded IRI paths in SQL. It follows the tag's flattening of @id and @value. Type values select a vocabulary without adding a separate equality condition. The organization name and city use Cologne phonetics when selected by the pinned index precedence. Exact, existence and prefix matching accept up to 32 filters against 512 indexed values per credential. Registry, issuer, trust and wallet listings accept up to 20 MiB of data and 16,384 entries. Structured @json values use exact canonical JSON comparison.

Trust grants are listed in insertion order. Removing and restoring trust appends the issuer. The untrusted list resolves issuers across the distributed registry, subtracting trust only for the requested type. It resolves at most eight DIDs at once. Trust writes require a syntactically valid issuer DID of up to 2,048 bytes and a credential type of up to 255 bytes. This enforces the OpenAPI issuer description and a portable SQL index bound. The Go trust store accepts other URI references.

### Presentation Exchange

Presentation Exchange compiles property paths, indexes, wildcards, pattern captures, enum and value types, holder constraints and nested submission groups. It rejects unsupported predicates, selective disclosure and unsafe regex features. Each definition permits 64 descriptors, 256 fields, 512 paths, 32 patterns and eight nested requirement levels.

For credential selection, the tag represents JWT subjects as arrays and singleton linked-data subjects as objects. Groups preserve requirement order and select each credential once. Basic descriptors may each select an identical verified credential. One identifier with conflicting signed contents is rejected. Projected data and credential copies each have a 4 MiB memory budget. A single presentation can contain 32 credentials. A submission can address multiple authenticated presentations from the same holder.

The v6.2.23 function `pe.ChooseVPFormat` selects the envelope by format name. JWT credential algorithms are matched against the definition. The holder independently signs its presentation with its DID key. In the pinned X509 suite the two algorithm lists say PS256. Go issues an ES256 holder presentation containing the PS256 credential. Rust interoperates with this behavior and requires supported asymmetric signing algorithms for both signatures.

### OpenID4VCI

OpenID4VCI uses the DID's `node-http-services-baseurl` service. References may follow up to five documents. If a local service is missing, the resolver probes the configured client certificate DNS names and common name over mutual TLS. Probe results expire after a minute and are isolated by DID. This avoids reusing the first tenant's identifier.

Only the OpenID4VCI node-to-node client presents the client certificate, with trust restricted to the configured store. Other requests use anonymous TLS. Metadata advertises web binding and the actual Nuts context in place of the two historical did:nuts templates.

Upstream starts automatic offers only when publishing to the legacy network. The Rust library and the `offer` example start them explicitly without adding an HTTP operation. The Go test driver calls the pinned public OfferCredential method over stdin on its own server. Both use the normal public token, proof and credential handlers. Authorization credentials go to the registry. Organization credentials also go to the wallet.

Code-based credential requests use the same callback, a signed holder proof and verification before import. A delegated authorization server is the proof audience in this flow. In both credential flows a client must receive a Bearer grant. A supplied token or nonce lifetime must be between one second and one day. A pre-authorized offer requires a challenge. The proof must name the correct holder when it includes an issuer claim. The credential endpoint rejects duplicate Authorization headers.

## Discovery

Discovery signs JWT presentations, including a self-attested registration credential when selected by the service definition. Servers reject replay even after a replacement. They serve deltas up to 10 MiB per page. Clients authenticate the complete page before updating the database. A failed page keeps the previous cursor for retry. A change of seed causes a full reload.

Each service polls independently, with up to four pages and sixteen signature checks in flight. A temporary verification failure hides the record. A server republishes it at a new cursor position when verification succeeds. Confirmed revocations remove the presentation and retain its replay marker until expiry.

Renewal is scheduled at 45% of the actual presentation lifetime. A 45-second SQL lease serializes publication, renewal and retraction for one subject on one service across processes. A competing manual request waits up to two seconds before returning 409. Operations have a 30-second budget. A crash can delay a retry until the lease expires. Delivery to an external server and the local database update are separate operations. The client shortens the lifetime to respect the earliest credential expiry.

Discovery reads `discovery.client.refresh_interval` only when `discovery.client.refreshinterval` is zero. If both are zero, polling is disabled. Positive intervals have a 50 ms lower bound. Search binds up to 32 filters against one credential, treats SQL wildcard characters as literals and limits output to 20 MiB.

## Authorization

The v6.2.23 policy backend is local. The optional Rust extension `policy.url` replaces local policy lookup with a guarded GET carrying a single `scope` query parameter. Only HTTP 200 with a single `application/json` content type can supply a mapping. The response must contain the same wallet owner mapping that would occur under that scope in a policy file.

RFC 021 looks up policy again at the token endpoint. A 404 means unknown scope. Failure never grants access. The client sends no credentials to this endpoint.

### Service tokens and introspection

RFC 021 accepts a signed JWT or linked-data VP and both Bearer and DPoP tokens. Remote metadata must match its issuer. Token and policy endpoints must share that origin. The web client authority must match the signing DID.

Standard introspection projects mapped fields. Extended introspection returns the signed evidence, as in the pinned node. The server persists a lookup hash and encrypts the introspection responses with AES-256-GCM under the random token. A database read alone does not disclose the presented claims. The client's token reuse cache is in memory.

In strict mode only, deactivated local subjects cannot start new IAM grants, redeem grants or reuse a cached service token. The pinned subject existence check counts historical subjects. The non-strict profile follows that behavior. Deactivation removes local signing references in either mode. A token already in a caller's possession retains its original lifetime.

### Browser and user sessions

Self-attested employee claims from Go use its relative UUID profile. Rust emits absolute IDs for new linked-data employee assertions.

Browser flows use one-use request objects, S256 PKCE, a signed client entity statement and a 60-second authorization session. The user entry route `GET /oauth2/{subjectID}/user` exists outside the OpenAPI paths. A random Secure HttpOnly cookie wraps each ephemeral employee wallet key. SQL holds the ciphertext. The organization presents first and the user wallet follows if requested.

The application polls with a separate random session handle. As in Go, pending reads return empty access_token and token_type. The completed response can be read once.

Browser entry, wallet state, request object, PKCE state, verifier challenge, authorization grant and completed result are encrypted using their individual random handles. One conditional SQL update exchanges the live verifier state for a code. The node treats the database as trusted for writes. Failure redirects contain a general error to avoid leaking upstream responses.
