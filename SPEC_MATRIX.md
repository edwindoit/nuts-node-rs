# Nuts v6.2.23 compatibility

Reference: nuts-foundation/nuts-node tag v6.2.23, commit 9c3bc8e0a2ada88973399f3066d63590df229c6e.
The build host has no Docker client or daemon. The reference for live checks is a local Go build using the Dockerfile toolchain and flags. Container suites are reported separately.

## Operations

### `auth/iam.partial.yaml`

| Method and path | Operation | Coverage |
|---|---|---|
| `POST /oauth2/{subjectID}/token` | handleTokenRequest | Pending |
| `GET /oauth2/{subjectID}/authorize` | handleAuthorizeRequest | Pending |
| `GET /oauth2/{subjectID}/request.jwt/{id}` | requestJWTByGet | Pending |
| `POST /oauth2/{subjectID}/request.jwt/{id}` | requestJWTByPost | Pending |
| `GET /oauth2/{subjectID}/callback` | callback | Pending |
| `GET /oauth2/{subjectID}/presentation_definition` | presentationDefinition | Pending |
| `POST /oauth2/{subjectID}/response` | handleAuthorizeResponse | Pending |
| `GET /.well-known/oauth-authorization-server/oauth2/{subjectID}` | OAuthAuthorizationServerMetadata | Pending |
| `GET /.well-known/openid-configuration/oauth2/{subjectID}` | OpenIDConfiguration | Pending |
| `GET /oauth2/{subjectID}/oauth-client` | OAuthClientMetadata | Pending |
| `GET /statuslist/{did}/{page}` | statusList | Pending |

### `auth/v1.yaml`

| Method and path | Operation | Coverage |
|---|---|---|
| `POST /internal/auth/v1/signature/session` | createSignSession | Excluded legacy auth |
| `GET /internal/auth/v1/signature/session/{sessionID}` | getSignSessionStatus | Excluded legacy auth |
| `PUT /internal/auth/v1/signature/verify` | verifySignature | Excluded legacy auth |
| `GET /public/auth/v1/contract/{contractType}` | getContractByType | Excluded legacy auth |
| `PUT /internal/auth/v1/contract/drawup` | drawUpContract | Excluded legacy auth |
| `POST /internal/auth/v1/jwt-grant` | createJwtGrant | Excluded legacy auth |
| `POST /internal/auth/v1/request-access-token` | requestAccessToken | Excluded legacy auth |
| `POST /n2n/auth/v1/accesstoken` | createAccessToken | Excluded legacy auth |
| `HEAD /internal/auth/v1/accesstoken/verify` | verifyAccessToken | Excluded legacy auth |
| `POST /internal/auth/v1/accesstoken/introspect` | introspectAccessToken | Excluded legacy auth |

### `auth/v2.yaml`

| Method and path | Operation | Coverage |
|---|---|---|
| `POST /internal/auth/v2/{subjectID}/request-service-access-token` | requestServiceAccessToken | Pending |
| `POST /internal/auth/v2/{subjectID}/request-user-access-token` | requestUserAccessToken | Pending |
| `POST /internal/auth/v2/{subjectID}/request-credential` | requestOpenid4VCICredentialIssuance | Pending |
| `GET /internal/auth/v2/accesstoken/{sessionID}` | retrieveAccessToken | Pending |
| `POST /internal/auth/v2/accesstoken/introspect` | introspectAccessToken | Pending |
| `POST /internal/auth/v2/accesstoken/introspect_extended` | introspectAccessTokenExtended | Pending |
| `POST /internal/auth/v2/dpop/{kid}` | createDPoPProof | Pending |
| `POST /internal/auth/v2/dpop/validate` | validateDPoPProof | Pending |

### `crypto/v1.yaml`

| Method and path | Operation | Coverage |
|---|---|---|
| `POST /internal/crypto/v1/sign_jwt` | signJwt | Pending |
| `POST /internal/crypto/v1/sign_jws` | signJws | Pending |
| `POST /internal/crypto/v1/encrypt_jwe` | encryptJwe | Pending |
| `POST /internal/crypto/v1/decrypt_jwe` | decryptJwe | Pending |

### `didman/v1.yaml`

| Method and path | Operation | Coverage |
|---|---|---|
| `GET /internal/didman/v1/did/{did}/contactinfo` | getContactInformation | Excluded didman |
| `PUT /internal/didman/v1/did/{did}/contactinfo` | updateContactInformation | Excluded didman |
| `POST /internal/didman/v1/did/{did}/endpoint` | addEndpoint | Excluded didman |
| `PUT /internal/didman/v1/did/{did}/endpoint/{type}` | updateEndpoint | Excluded didman |
| `DELETE /internal/didman/v1/did/{did}/endpoint/{type}` | deleteEndpointsByType | Excluded didman |
| `GET /internal/didman/v1/did/{did}/compoundservice` | getCompoundServices | Excluded didman |
| `POST /internal/didman/v1/did/{did}/compoundservice` | addCompoundService | Excluded didman |
| `PUT /internal/didman/v1/did/{did}/compoundservice/{type}` | updateCompoundService | Excluded didman |
| `GET /internal/didman/v1/did/{did}/compoundservice/{compoundServiceType}/endpoint/{endpointType}` | getCompoundServiceEndpoint | Excluded didman |
| `DELETE /internal/didman/v1/service/{id}` | deleteService | Excluded didman |
| `GET /internal/didman/v1/search/organizations` | searchOrganizations | Excluded didman |

### `discovery/server.yaml`

| Method and path | Operation | Coverage |
|---|---|---|
| `GET /discovery/{serviceID}` | getPresentations | Pending |
| `POST /discovery/{serviceID}` | registerPresentation | Pending |

### `discovery/v1.yaml`

| Method and path | Operation | Coverage |
|---|---|---|
| `GET /internal/discovery/v1` | getServices | Pending |
| `GET /internal/discovery/v1/{serviceID}` | searchPresentations | Pending |
| `GET /internal/discovery/v1/{serviceID}/{subjectID}` | getServiceActivation | Pending |
| `POST /internal/discovery/v1/{serviceID}/{subjectID}` | activateServiceForSubject | Pending |
| `DELETE /internal/discovery/v1/{serviceID}/{subjectID}` | deactivateServiceForSubject | Pending |

### `monitoring/v1.yaml`

| Method and path | Operation | Coverage |
|---|---|---|
| `GET /health` | checkHealth | Pending |
| `GET /status` | getStatus | Pending |
| `GET /status/diagnostics` | getDiagnostics | Pending |
| `GET /metrics` | getMetrics | Pending |

### `network/v1.yaml`

| Method and path | Operation | Coverage |
|---|---|---|
| `GET /internal/network/v1/transaction` | listTransactions | Excluded DAG |
| `GET /internal/network/v1/transaction/{ref}` | getTransaction | Excluded DAG |
| `GET /internal/network/v1/transaction/{ref}/payload` | getTransactionPayload | Excluded DAG |
| `GET /internal/network/v1/diagnostics/peers` | getPeerDiagnostics | Excluded DAG |
| `GET /internal/network/v1/diagnostics/graph` | renderGraph | Excluded DAG |
| `POST /internal/network/v1/reprocess` | reprocess | Excluded DAG |
| `GET /internal/network/v1/events` | ListEvents | Excluded DAG |
| `GET /internal/network/v1/addressbook` | getAddressBook | Excluded DAG |

### `vcr/openid4vci_v0.yaml`

| Method and path | Operation | Coverage |
|---|---|---|
| `GET /n2n/identity/{did}/.well-known/openid-credential-wallet` | getOAuth2ClientMetadata | Pending |
| `GET /n2n/identity/{did}/.well-known/oauth-authorization-server` | getOIDCProviderMetadata | Pending |
| `GET /n2n/identity/{did}/.well-known/openid-credential-issuer` | getOpenID4VCIIssuerMetadata | Pending |
| `HEAD /n2n/identity/{did}/.well-known/openid-credential-issuer` | getOpenID4VCIIssuerMetadataHeaders | Pending |
| `POST /n2n/identity/{did}/token` | requestAccessToken | Pending |
| `POST /n2n/identity/{did}/openid4vci/credential` | requestCredential | Pending |
| `GET /n2n/identity/{did}/openid4vci/credential_offer` | handleCredentialOffer | Pending |

### `vcr/vcr_v2.yaml`

| Method and path | Operation | Coverage |
|---|---|---|
| `GET /internal/vcr/v2/vc/{id}` | resolveVC | Pending |
| `POST /internal/vcr/v2/search` | searchVCs | Pending |
| `POST /internal/vcr/v2/issuer/vc` | issueVC | Pending |
| `GET /internal/vcr/v2/issuer/vc/search` | searchIssuedVCs | Pending |
| `DELETE /internal/vcr/v2/issuer/vc/{id}` | revokeVC | Pending |
| `POST /internal/vcr/v2/verifier/vc` | verifyVC | Pending |
| `POST /internal/vcr/v2/verifier/vp` | verifyVP | Pending |
| `POST /internal/vcr/v2/verifier/trust` | trustIssuer | Pending |
| `DELETE /internal/vcr/v2/verifier/trust` | untrustIssuer | Pending |
| `GET /internal/vcr/v2/verifier/{credentialType}/trusted` | listTrusted | Pending |
| `GET /internal/vcr/v2/verifier/{credentialType}/untrusted` | listUntrusted | Pending |
| `POST /internal/vcr/v2/holder/vp` | createVP | Pending |
| `GET /internal/vcr/v2/holder/{subjectID}/vc` | getCredentialsInWallet | Pending |
| `POST /internal/vcr/v2/holder/{subjectID}/vc` | loadVC | Pending |
| `DELETE /internal/vcr/v2/holder/{subjectID}/vc/{id}` | removeCredentialFromWallet | Pending |
| `GET /internal/vcr/v2/holder/{subjectID}/vc/search` | searchCredentialsInWallet | Pending |

### `vdr/v1.yaml`

| Method and path | Operation | Coverage |
|---|---|---|
| `POST /internal/vdr/v1/did` | createDID | Excluded did:nuts |
| `GET /internal/vdr/v1/did/{did}` | getDID | Excluded did:nuts |
| `PUT /internal/vdr/v1/did/{did}` | updateDID | Excluded did:nuts |
| `DELETE /internal/vdr/v1/did/{did}` | deactivateDID | Excluded did:nuts |
| `GET /internal/vdr/v1/did/conflicted` | conflictedDIDs | Excluded did:nuts |
| `POST /internal/vdr/v1/did/{did}/verificationmethod` | addNewVerificationMethod | Excluded did:nuts |
| `DELETE /internal/vdr/v1/did/{did}/verificationmethod/{kid}` | deleteVerificationMethod | Excluded did:nuts |

### `vdr/v2.yaml`

| Method and path | Operation | Coverage |
|---|---|---|
| `GET /internal/vdr/v2/did/{did}` | resolveDID | Pending |
| `POST /internal/vdr/v2/subject` | createSubject | Pending |
| `GET /internal/vdr/v2/subject` | listSubjects | Pending |
| `GET /internal/vdr/v2/subject/{id}` | subjectDIDs | Pending |
| `DELETE /internal/vdr/v2/subject/{id}` | deactivate | Pending |
| `POST /internal/vdr/v2/subject/{id}/service` | createService | Pending |
| `GET /internal/vdr/v2/subject/{id}/service` | findServices | Pending |
| `DELETE /internal/vdr/v2/subject/{id}/service/{serviceId}` | deleteService | Pending |
| `POST /internal/vdr/v2/subject/{id}/service/{serviceId}` | updateService | Pending |
| `POST /internal/vdr/v2/subject/{id}/verificationmethod` | addVerificationMethod | Pending |
| `GET /iam/{id}/did.json` | getTenantWebDID | Pending |
| `GET /.well-known/did.json` | getRootWebDID | Pending |

## Server options

Includes YAML-only engine options. CLI uses dotted names. The environment prefix is `NUTS_` with uppercase keys and underscores for dots.

| Option | Coverage |
|---|---|
| `auth.accesstokenlifespan` | Pending |
| `auth.authorizationendpoint.enabled` | Pending |
| `auth.clockskew` | Pending |
| `auth.contractvalidators` | Excluded contracts |
| `auth.http.timeout` | Pending |
| `auth.irma.autoupdateschemas` | Excluded IRMA |
| `auth.irma.cors.origin` | Excluded IRMA |
| `auth.irma.schememanager` | Excluded IRMA |
| `configfile` | Pending |
| `cpuprofile` | Pending |
| `crypto.azurekv.auth.type` | Pending |
| `crypto.azurekv.hsm` | Pending |
| `crypto.azurekv.timeout` | Pending |
| `crypto.azurekv.url` | Pending |
| `crypto.external.timeout` | Pending |
| `crypto.external.url` | Pending |
| `crypto.storage` | Pending |
| `crypto.vault.address` | Pending |
| `crypto.vault.pathprefix` | Pending |
| `crypto.vault.timeout` | Pending |
| `crypto.vault.token` | Pending |
| `datadir` | Pending |
| `didmethods` | Pending |
| `discovery.client.refresh_interval` | Pending |
| `discovery.client.refreshinterval` | Pending |
| `discovery.definitions.directory` | Pending |
| `discovery.server.ids` | Pending |
| `events.nats.hostname` | Excluded NATS |
| `events.nats.port` | Excluded NATS |
| `events.nats.storagedir` | Excluded NATS |
| `events.nats.timeout` | Excluded NATS |
| `goldenhammer.enabled` | Excluded Golden Hammer |
| `goldenhammer.interval` | Excluded Golden Hammer |
| `help` | Pending |
| `http.cache.maxbytes` | Pending |
| `http.client.allowedinternalcidrs` | Pending |
| `http.client.deniedcidrs` | Pending |
| `http.clientipheader` | Pending |
| `http.internal.address` | Pending |
| `http.internal.auth.audience` | Pending |
| `http.internal.auth.authorizedkeyspath` | Pending |
| `http.internal.auth.type` | Pending |
| `http.log` | Pending |
| `http.public.address` | Pending |
| `httpclient.timeout` | Pending |
| `internalratelimiter` | Pending |
| `jsonld.contexts.localmapping` | Pending |
| `jsonld.contexts.remoteallowlist` | Pending |
| `loggerformat` | Pending |
| `network.bootstrapnodes` | Excluded DAG |
| `network.connectiontimeout` | Excluded DAG |
| `network.enablediscovery` | Excluded DAG |
| `network.grpcaddr` | Excluded DAG |
| `network.idletimeout` | Excluded DAG |
| `network.maxbackoff` | Excluded DAG |
| `network.nodedid` | Excluded DAG |
| `network.protocols` | Excluded DAG |
| `network.v2.diagnosticsinterval` | Excluded DAG |
| `network.v2.gossipinterval` | Excluded DAG |
| `pki.denylist.trustedsigner` | Pending |
| `pki.denylist.url` | Pending |
| `pki.maxupdatefailhours` | Pending |
| `pki.softfail` | Pending |
| `policy.directory` | Pending |
| `storage.bbolt.backup.directory` | Excluded BBolt |
| `storage.bbolt.backup.interval` | Excluded BBolt |
| `storage.bbolt.locktimeout` | Excluded BBolt |
| `storage.redis.address` | Pending |
| `storage.redis.database` | Pending |
| `storage.redis.password` | Pending |
| `storage.redis.sentinel.master` | Pending |
| `storage.redis.sentinel.nodes` | Pending |
| `storage.redis.sentinel.password` | Pending |
| `storage.redis.sentinel.username` | Pending |
| `storage.redis.tls.truststorefile` | Pending |
| `storage.redis.username` | Pending |
| `storage.session.memcached.address` | Pending |
| `storage.session.redis.address` | Pending |
| `storage.session.redis.database` | Pending |
| `storage.session.redis.password` | Pending |
| `storage.session.redis.sentinel.master` | Pending |
| `storage.session.redis.sentinel.nodes` | Pending |
| `storage.session.redis.sentinel.password` | Pending |
| `storage.session.redis.sentinel.username` | Pending |
| `storage.session.redis.tls.truststorefile` | Pending |
| `storage.session.redis.username` | Pending |
| `storage.sql.connection` | Pending |
| `storage.sql.rdsiam.dbuser` | Pending |
| `storage.sql.rdsiam.enabled` | Pending |
| `storage.sql.rdsiam.region` | Pending |
| `storage.sql.rdsiam.tokenrefreshinterval` | Pending |
| `strictmode` | Pending |
| `tls.certfile` | Pending |
| `tls.certheader` | Pending |
| `tls.certkeyfile` | Pending |
| `tls.offload` | Pending |
| `tls.truststorefile` | Pending |
| `tracing.endpoint` | Pending |
| `tracing.insecure` | Pending |
| `tracing.servicename` | Pending |
| `url` | Pending |
| `vcr.openid4vci.definitionsdir` | Pending |
| `vcr.openid4vci.enabled` | Pending |
| `vcr.openid4vci.timeout` | Pending |
| `verbosity` | Pending |
