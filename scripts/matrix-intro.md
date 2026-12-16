# Nuts v6.2.23 compatibility

Reference: nuts-foundation/nuts-node tag v6.2.23, commit 9c3bc8e0a2ada88973399f3066d63590df229c6e.
The build host has no Docker client or daemon. The reference for live checks is a local Go build using the Dockerfile toolchain and flags. Container suites are reported separately.

This implementation uses new databases. It consolidates the 11 pinned Goose migrations into a portable baseline, then adds SQL sessions, encrypted keys, indexes and trust records. It does not import an existing Go database. Use separate data directories.

The listener split follows http/engine.go. The public interface includes status and diagnostics. Only internal application routes use the authorized_keys middleware. Both interfaces enforce request size, concurrency and processing time limits. Structured audit events omit query strings and path captures. Authenticated internal bearer tokens remain reusable until expiry. Single-use protocol nonces use an atomic SQL insert.

The node uses stricter DPoP target comparison (scheme and port included), a 60-second proof window plus bounded skew, and denies link-local metadata in every mode. Local development permits HTTP and loopback. Private address ranges require an explicit CIDR grant. HTTP redirects and proxy environment variables are disabled. RSA operations use AWS-LC, TLS uses rustls. The signed denylist is checked after the standard TLS verifier. The legacy gRPC CRL distribution service is excluded.

Local subjects use one web DID. The public routes are `/iam/{id}/did.json` and `/.well-known/did.json`. The latter returns 404 if the root has no document. Only web subjects support local writes. Resolution supports web, key, jwk and x509. The x509 resolver requires the protected x5c chain, an explicit CA fingerprint and supported subject or SAN selectors. Weak keys, malformed services and unknown methods return 4xx. Public DID caching honors cache controls up to five minutes. Internal paths accept fully encoded DID parameters as well as Go's original form.

The TLS test harness creates a temporary CA and loopback reverse proxy. Go on macOS uses the system trust store. The interop build adds that CA only to the Go test transport with a build overlay. The source checkout, operating system trust and signature checks remain unchanged. Other reference tests use the unmodified Go binary.
