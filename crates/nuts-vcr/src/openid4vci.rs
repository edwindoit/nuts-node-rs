//! Pre-authorized OpenID4VCI as implemented by v6.2.23. Offers, codes,
//! access tokens and proof challenges are bound to a single issuer and VC.
use crate::{Credential, Vcr, ld};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{Path, RawQuery, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use nuts_core::{
    Config, Error, Outbound, Result, digest, field, now, random_token, secret_eq, values,
};
use nuts_crypto::{Compact, audience, check_times, strict_json};
use percent_encoding::percent_decode_str;
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::time::Duration;
use zeroize::Zeroizing;
const GRANT: &str = "urn:ietf:params:oauth:grant-type:pre-authorized_code";
const PROOF: &str = "openid4vci-proof+jwt";
const TTL: i64 = 900;
const SERVICE: &str = "node-http-services-baseurl";
const ISSUER: &str = "/.well-known/openid-credential-issuer";
const PROVIDER: &str = "/.well-known/oauth-authorization-server";
const WALLET: &str = "/.well-known/openid-credential-wallet";
const CREDENTIAL: &str = "/openid4vci/credential";
const OFFER: &str = "/openid4vci/credential_offer";
const TOKEN: &str = "/token";
pub(crate) struct Issuance {
    timeout: Duration,
    enabled: bool,
    supported: Vec<Value>,
    http: Outbound,
    origins: Vec<String>,
    probes: moka::future::Cache<String, Option<String>>,
}
fn invalid() -> Error {
    Error::invalid("invalid credential offer or issuer metadata")
}
impl Issuance {
    pub async fn load(cfg: &Config, vdr: &nuts_vdr::Vdr, public: &Outbound) -> Result<Self> {
        let mut supported = Vec::new();
        // Keep the two built-in templates. Advertise the native binding
        // method and the context the node actually uses for web issuance.
        for kind in ["NutsAuthorizationCredential", "NutsOrganizationCredential"] {
            supported.push(json!({"format":"ldp_vc","cryptographic_binding_methods_supported":["did:web"],
                "credential_definition":{"@context":[ld::VC,ld::NUTS],"type":["VerifiableCredential",kind]}}));
        }
        let dir = cfg.get("vcr.openid4vci.definitionsdir");
        let enabled = cfg.flag("vcr.openid4vci.enabled");
        if enabled && !dir.is_empty() {
            let mut queue = vec![std::path::PathBuf::from(dir)];
            let mut files = Vec::new();
            while let Some(dir) = queue.pop() {
                let mut entries = tokio::fs::read_dir(dir).await?;
                while let Some(entry) = entries.next_entry().await? {
                    let ty = entry.file_type().await?;
                    if ty.is_dir() {
                        queue.push(entry.path())
                    } else if ty.is_file() && entry.path().extension().is_some_and(|e| e == "json")
                    {
                        files.push(entry.path())
                    }
                }
            }
            files.sort_unstable();
            for path in files {
                let data = tokio::fs::read(path).await?;
                let def = strict_json(&data)?;
                if !def.is_object() {
                    return Err(invalid());
                }
                supported.push(def);
            }
        }
        let (http, origins) = vdr.pki().credential_client(cfg, public).await?;
        Ok(Self {
            http,
            origins,
            probes: moka::future::Cache::builder()
                .max_capacity(1024)
                .time_to_live(Duration::from_secs(60))
                .build(),
            enabled,
            timeout: cfg.duration("vcr.openid4vci.timeout")?,
            supported,
        })
    }
}
#[derive(Serialize, Deserialize)]
struct Access {
    credential_id: String,
    challenge_hash: String,
}
#[derive(Deserialize)]
struct Grant {
    grant_type: String,
    #[serde(rename = "pre-authorized_code", default)]
    code: String,
}
#[derive(Deserialize)]
struct OfferQuery {
    credential_offer: Option<String>,
}
fn failure(status: StatusCode, code: &'static str) -> Response {
    (status, Json(json!({"error":code}))).into_response()
}
fn bad(code: &'static str) -> Response {
    failure(StatusCode::BAD_REQUEST, code)
}
fn not_found() -> Response {
    failure(StatusCode::NOT_FOUND, "invalid_request")
}
fn server_error(_: Error) -> Response {
    failure(StatusCode::INTERNAL_SERVER_ERROR, "server_error")
}
/// Parse the two v6 credential flows' bearer grants before constructing an
/// Authorization header or signing issuer-supplied data. The code flow permits
/// an absent challenge. The pre-authorized flow additionally requires it.
pub fn credential_grant(reply: &Value) -> Result<(&str, Option<&str>)> {
    let bearer = field(reply, "access_token")?;
    let token = bearer.trim_end_matches('=');
    let nonce = reply
        .get("c_nonce")
        .map(|_| field(reply, "c_nonce"))
        .transpose()?;
    if reply.get("error").is_some()
        || !field(reply, "token_type")?.eq_ignore_ascii_case("bearer")
        || bearer.len() > 8192
        || token.is_empty()
        || !token.bytes().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b'_' | b'~' | b'+' | b'/')
        })
        || nonce.is_some_and(|s| s.len() > 1024 || s.chars().any(char::is_control))
        || nonce.is_none() && reply.get("c_nonce_expires_in").is_some()
        || ["expires_in", "c_nonce_expires_in"].iter().any(|name| {
            reply
                .get(name)
                .is_some_and(|value| value.as_i64().is_none_or(|t| !(1..=86400).contains(&t)))
        })
    {
        return Err(Error::upstream("invalid credential grant"));
    }
    Ok((bearer, nonce))
}
fn definition(c: &Credential) -> Value {
    json!({"@context":values(&c.document["@context"]),"type":values(&c.document["type"])})
}
fn valid_definition(def: &Value, offer: bool) -> bool {
    (!offer || def.get("credentialSubject").is_none())
        && ["@context", "type"].iter().all(|key| {
            def[*key].as_array().is_some_and(|a| {
                !a.is_empty()
                    && a.len() <= 16
                    && a.iter().enumerate().all(|(i, x)| {
                        x.as_str().is_some_and(|s| !s.is_empty()) && !a[..i].contains(x)
                    })
            })
        })
}
fn matches_definition(doc: &Value, def: &Value) -> bool {
    values(&doc["type"]).len() == values(&def["type"]).len()
        && ["@context", "type"].iter().all(|key| {
            values(&def[*key])
                .iter()
                .all(|v| values(&doc[*key]).contains(v))
        })
}
fn identifier(base: &str, did: &str) -> String {
    format!(
        "{}/n2n/identity/{}",
        base.trim_end_matches('/'),
        did.replace('%', "%25")
    )
}
/// Encode the DID as a single path argument. Echo in the Go oracle
/// distinguishes a fully escaped segment from a partially escaped one.
fn transport_url(endpoint: &str) -> Result<String> {
    let (base, path) = endpoint.split_once("/n2n/identity/").ok_or_else(invalid)?;
    let (did, tail) = path.split_once('/').ok_or_else(invalid)?;
    Ok(format!(
        "{base}/n2n/identity/{}/{tail}",
        did.replace(':', "%3A")
    ))
}
fn issuer_did(identifier: &str) -> Result<String> {
    let (_, segment) = identifier
        .rsplit_once("/n2n/identity/")
        .ok_or_else(invalid)?;
    let did = percent_decode_str(segment)
        .decode_utf8()
        .map_err(|_| invalid())?;
    if !did.starts_with("did:web:") || did.contains(['?', '#', '/']) {
        return Err(invalid());
    }
    Ok(did.into_owned())
}
impl Vcr {
    pub(crate) fn issuance_routes(&self) -> Router {
        if !self.issuance.enabled {
            return Router::new();
        }
        Router::new()
            .route(
                "/n2n/identity/{did}/.well-known/openid-credential-wallet",
                get(wallet_metadata),
            )
            .route(
                "/n2n/identity/{did}/.well-known/oauth-authorization-server",
                get(provider_metadata),
            )
            .route(
                "/n2n/identity/{did}/.well-known/openid-credential-issuer",
                get(issuer_metadata).head(issuer_head),
            )
            .route("/n2n/identity/{did}/token", post(token))
            .route(
                "/n2n/identity/{did}/openid4vci/credential",
                post(credential),
            )
            .route(
                "/n2n/identity/{did}/openid4vci/credential_offer",
                get(offer),
            )
            .with_state(self.clone())
    }
    async fn vci_identifier(&self, did: &str, local: bool) -> Result<String> {
        if !self.issuance.enabled || !did.starts_with("did:web:") {
            return Err(invalid());
        }
        if local {
            self.vdr.subject_for(did).await?;
        }
        let Some(base) = self.vdr.service_url(did, SERVICE).await? else {
            if !local || self.issuance.origins.is_empty() {
                return Err(invalid());
            }
            // The tag probes a local TLS certificate only after a DID service
            // lookup misses. Bound both successful and negative probes by DID.
            return self
                .issuance
                .probes
                .get_with_by_ref(did, self.probe_identifier(did))
                .await
                .ok_or_else(invalid);
        };
        let base = base.as_str();
        let parsed = self.http.validate(base)?;
        if parsed.query().is_some() || base.len() > 2048 {
            return Err(invalid());
        }
        Ok(identifier(base, did))
    }
    async fn probe_identifier(&self, did: &str) -> Option<String> {
        let probe = async {
            for origin in &self.issuance.origins {
                let id = identifier(origin, did);
                let endpoint = transport_url(&format!("{id}{ISSUER}")).ok()?;
                let Ok(request) = self.issuance.http.request(Method::HEAD, &endpoint) else {
                    continue;
                };
                let Ok(reply) = self.issuance.http.send(request).await else {
                    continue;
                };
                if reply.status == StatusCode::OK
                    && reply
                        .headers
                        .get(header::CONTENT_TYPE)
                        .is_some_and(|v| v == "application/json")
                {
                    return Some(id);
                }
            }
            None
        };
        tokio::time::timeout(Duration::from_secs(5), probe)
            .await
            .ok()
            .flatten()
    }
    async fn vci_get(&self, url: &str) -> Result<Value> {
        let req = self
            .issuance
            .http
            .request(Method::GET, &transport_url(url)?)?
            .timeout(self.issuance.timeout);
        let reply = self.issuance.http.send(req).await?.success()?;
        strict_json(&reply.body)
    }
    /// The web-only issuer does not publish to the legacy network.
    /// Calling this method explicitly starts a pre-authorized offer.
    pub async fn create_offer(&self, credential_id: &str) -> Result<Value> {
        let c = self.issued(credential_id).await?;
        if c.format() != "ldp_vc" || !c.valid_at(now()) || self.revoked(&c).await? {
            return Err(invalid());
        }
        let issuer = self.vci_identifier(&c.issuer, true).await?;
        let code = random_token();
        if !self
            .db
            .claim(
                &format!("vci:code:{}", c.issuer),
                &code,
                credential_id,
                now() + TTL,
            )
            .await?
        {
            return Err(Error::internal());
        }
        Ok(
            json!({"credential_issuer":issuer,"credentials":[{"format":"ldp_vc","credential_definition":definition(&c)}],
            "grants":{(GRANT):{"pre-authorized_code":code}}}),
        )
    }
    pub async fn offer_credential(&self, credential_id: &str) -> Result<()> {
        let c = self.issued(credential_id).await?;
        let terms = self.contexts.registry_terms(&c.document, false).await?;
        let wallet = self.vci_identifier(&c.subject, false).await?;
        let metadata = self.vci_get(&format!("{wallet}{WALLET}")).await?;
        let endpoint = field(&metadata, "credential_offer_endpoint")?;
        if endpoint != format!("{wallet}{OFFER}") {
            return Err(invalid());
        }
        let offer = self.create_offer(credential_id).await?;
        let req = self
            .issuance
            .http
            .request(Method::GET, &transport_url(endpoint)?)?
            .timeout(self.issuance.timeout)
            .query(&[("credential_offer", serde_json::to_string(&offer)?)]);
        let res = self.issuance.http.send(req).await?.success()?;
        if strict_json(&res.body)?["status"] != "credential_received" {
            return Err(invalid());
        }
        let mut tx = self.db.begin().await?;
        terms.register(&mut tx, credential_id).await?;
        tx.commit().await?;
        Ok(())
    }
    async fn receive_offer(
        &self,
        holder: &str,
        issuer: &str,
        def: &Value,
        code: &str,
    ) -> Result<()> {
        let did = issuer_did(issuer)?;
        if self.vci_identifier(&did, false).await? != issuer {
            return Err(invalid());
        }
        let (metadata, provider) = tokio::try_join!(
            async { self.vci_get(&format!("{issuer}{ISSUER}")).await },
            async { self.vci_get(&format!("{issuer}{PROVIDER}")).await }
        )?;
        let token_url = field(&provider, "token_endpoint")?;
        let credential_url = field(&metadata, "credential_endpoint")?;
        if provider["issuer"] != issuer
            || metadata["credential_issuer"] != issuer
            || token_url != format!("{issuer}{TOKEN}")
            || credential_url != format!("{issuer}{CREDENTIAL}")
        {
            return Err(invalid());
        }
        let req = self
            .issuance
            .http
            .request(Method::POST, &transport_url(token_url)?)?
            .timeout(self.issuance.timeout)
            .form(&[("grant_type", GRANT), ("pre-authorized_code", code)]);
        let response = self.issuance.http.send(req).await?.success()?;
        let token = strict_json(&response.body)?;
        let (bearer, nonce) = credential_grant(&token)?;
        let nonce = nonce.ok_or_else(invalid)?;
        let signer = self.vdr.signer(holder).await?;
        let claims = json!({"aud":[issuer],"iat":now(),"nonce":nonce});
        let jwt = signer.key.jws(
            json!({"kid":signer.kid,"typ":PROOF}),
            &serde_json::to_vec(&claims)?,
            false,
        )?;
        let body = json!({"format":"ldp_vc","credential_definition":def,"proof":{"proof_type":"jwt","jwt":jwt}});
        let req = self
            .issuance
            .http
            .request(Method::POST, &transport_url(credential_url)?)?
            .timeout(self.issuance.timeout)
            .bearer_auth(bearer)
            .json(&body);
        let response = self.issuance.http.send(req).await?.success()?;
        let reply = strict_json(&response.body)?;
        let raw = &reply["credential"];
        if reply["format"] != "ldp_vc" || raw["issuer"] != did || !matches_definition(raw, def) {
            return Err(invalid());
        }
        self.put_wallet(holder, raw, true).await
    }
    async fn valid_request_proof(
        &self,
        proof: &Value,
        holder: &str,
        issuer: &str,
        expected: &str,
    ) -> Result<()> {
        if proof["proof_type"] != "jwt" {
            return Err(invalid());
        }
        let jws = Compact::parse_iam(field(proof, "jwt")?)?;
        let kid = jws.kid()?;
        if jws.header()["typ"] != PROOF || kid.split_once('#').map(|x| x.0) != Some(holder) {
            return Err(invalid());
        }
        let key = self
            .vdr
            .key(kid, "assertionMethod", Some(jws.header()))
            .await?;
        let claims = jws.claims(&key)?;
        check_times(&claims, 5, false)?;
        if claims["iat"].as_i64().is_none_or(|t| t < now() - 60)
            || claims.get("iss").is_some_and(|s| s != holder)
            || !audience(&claims, issuer)
            || !secret_eq(&digest(field(&claims, "nonce")?), expected)
        {
            return Err(invalid());
        }
        Ok(())
    }
}
async fn issuer_head(State(v): State<Vcr>, Path(did): Path<String>) -> Response {
    let code = if v.vdr.subject_for(&did).await.is_ok() {
        StatusCode::OK
    } else {
        StatusCode::NOT_FOUND
    };
    (code, [(header::CONTENT_TYPE, "application/json")]).into_response()
}
async fn issuer_metadata(State(v): State<Vcr>, Path(did): Path<String>) -> Response {
    let Ok(i) = v.vci_identifier(&did, true).await else {
        return not_found();
    };
    Json(json!({"credential_issuer":i,"credential_endpoint":format!("{i}{CREDENTIAL}"),"credentials_supported":v.issuance.supported})).into_response()
}
async fn wallet_metadata(State(v): State<Vcr>, Path(did): Path<String>) -> Response {
    let Ok(i) = v.vci_identifier(&did, true).await else {
        return not_found();
    };
    Json(json!({"credential_offer_endpoint":format!("{i}{OFFER}")})).into_response()
}
async fn provider_metadata(State(v): State<Vcr>, Path(did): Path<String>) -> Response {
    let Ok(i) = v.vci_identifier(&did, true).await else {
        return not_found();
    };
    Json(json!({"issuer":i,"token_endpoint":format!("{i}{TOKEN}"),"pre-authorized_grant_anonymous_access_supported":true})).into_response()
}
async fn token(State(v): State<Vcr>, Path(did): Path<String>, body: Bytes) -> Response {
    if v.vci_identifier(&did, true).await.is_err() {
        return not_found();
    }
    let Ok(form) = serde_urlencoded::from_bytes::<Grant>(&body) else {
        return bad("invalid_request");
    };
    if form.grant_type != GRANT {
        return bad("unsupported_grant_type");
    }
    let code = Zeroizing::new(form.code);
    let id = match v.db.take::<String>(&format!("vci:code:{did}"), &code).await {
        Ok(Some(id)) => id,
        Ok(None) => return bad("invalid_grant"),
        Err(e) => return server_error(e),
    };
    let token = random_token();
    let nonce = random_token();
    let session = Access {
        credential_id: id,
        challenge_hash: digest(&nonce),
    };
    match v.db.claim(&format!("vci:token:{did}"),&token,&session,now()+TTL).await{
        Ok(true)=>([(header::CACHE_CONTROL,"no-store")],Json(json!({"access_token":token,"expires_in":TTL,"token_type":"bearer","c_nonce":nonce}))).into_response(),
        _=>failure(StatusCode::INTERNAL_SERVER_ERROR,"server_error"),
    }
}
async fn credential(
    State(v): State<Vcr>,
    Path(did): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Ok(identifier) = v.vci_identifier(&did, true).await else {
        return not_found();
    };
    let mut authorization = headers.get_all(header::AUTHORIZATION).iter();
    let Some((_, token)) = authorization
        .next()
        .filter(|_| authorization.next().is_none())
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_once(' '))
        .filter(|(k, t)| k.eq_ignore_ascii_case("bearer") && t.len() == 43)
    else {
        return failure(StatusCode::UNAUTHORIZED, "invalid_token");
    };
    let Ok(request) = strict_json(&body) else {
        return bad("invalid_request");
    };
    if request["format"] != "ldp_vc" {
        return bad("unsupported_credential_type");
    }
    let def = &request["credential_definition"];
    if !valid_definition(def, false) {
        return bad("invalid_request");
    }
    let namespace = format!("vci:token:{did}");
    let session = match v.db.session::<Access>(&namespace, token).await {
        Ok(Some(access)) => access,
        Ok(None) => return bad("invalid_token"),
        Err(e) => return server_error(e),
    };
    let Ok(c) = v.issued(&session.credential_id).await else {
        return bad("invalid_token");
    };
    if c.issuer != did || !c.valid_at(now()) || v.revoked(&c).await.unwrap_or(true) {
        return bad("invalid_request");
    }
    if v.valid_request_proof(
        &request["proof"],
        &c.subject,
        &identifier,
        &session.challenge_hash,
    )
    .await
    .is_err()
    {
        let nonce = random_token();
        let next = Access {
            credential_id: c.id,
            challenge_hash: digest(&nonce),
        };
        return match v
            .db
            .transition(&namespace, token, &session, Some(&next))
            .await
        {
            Ok(true) => (
                StatusCode::BAD_REQUEST,
                Json(json!({"error":"invalid_proof","c_nonce":nonce,"c_nonce_expires_in":TTL})),
            )
                .into_response(),
            Ok(false) => bad("invalid_token"),
            Err(e) => server_error(e),
        };
    }
    if !matches_definition(&c.document, def) {
        return bad("invalid_request");
    }
    match v.db.transition(&namespace, token, &session, None).await {
        Ok(true) => (
            [(header::CACHE_CONTROL, "no-store")],
            Json(json!({"format":"ldp_vc","credential":c.raw})),
        )
            .into_response(),
        Ok(false) => bad("invalid_token"),
        Err(e) => server_error(e),
    }
}
async fn offer(State(v): State<Vcr>, Path(did): Path<String>, RawQuery(q): RawQuery) -> Response {
    let query = serde_urlencoded::from_str::<OfferQuery>(q.as_deref().unwrap_or_default());
    let Ok(OfferQuery {
        credential_offer: Some(raw),
    }) = query
    else {
        return Error::required_query("credential_offer").into_response();
    };
    if v.vci_identifier(&did, true).await.is_err() {
        return not_found();
    }
    let Ok(offer) = strict_json(raw.as_bytes()) else {
        return bad("invalid_request");
    };
    let Some([one]) = offer["credentials"].as_array().map(Vec::as_slice) else {
        return bad("invalid_request");
    };
    if one["format"] != "ldp_vc" {
        return bad("unsupported_credential_type");
    }
    let def = &one["credential_definition"];
    if !valid_definition(def, true) {
        return bad("invalid_request");
    }
    let Ok(code) = field(&offer["grants"][GRANT], "pre-authorized_code") else {
        return bad("invalid_grant");
    };
    let Ok(issuer) = field(&offer, "credential_issuer") else {
        return bad("invalid_request");
    };
    if code.len() > 1024 || issuer_did(issuer).is_err() {
        return bad("invalid_request");
    }
    match v.receive_offer(&did, issuer, def, code).await {
        Ok(()) => Json(json!({"status":"credential_received"})).into_response(),
        Err(e) if e.status.is_client_error() => bad("invalid_request"),
        Err(e) => server_error(e),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bearer_grants_do_not_accept_ambiguous_or_expired_responses() {
        let mut grant = json!({"access_token":"abc/+.~_==","token_type":"Bearer"});
        assert_eq!(credential_grant(&grant).unwrap(), ("abc/+.~_==", None));
        grant["c_nonce"] = "challenge".into();
        grant["c_nonce_expires_in"] = 900.into();
        assert_eq!(credential_grant(&grant).unwrap().1, Some("challenge"));
        for (field, bad) in [
            ("token_type", json!("DPoP")),
            ("access_token", json!("a b")),
            ("access_token", json!("a=b")),
            ("access_token", json!("=")),
            ("access_token", json!("x".repeat(8193))),
            ("c_nonce", json!("")),
            ("c_nonce", json!("x".repeat(1025))),
            ("c_nonce", json!(false)),
            ("c_nonce_expires_in", json!("60")),
            ("expires_in", json!(0)),
            ("expires_in", json!(86401)),
            ("error", json!("invalid_grant")),
        ] {
            let mut mutated = grant.clone();
            mutated[field] = bad;
            assert!(credential_grant(&mutated).is_err());
        }
    }
    #[test]
    fn escaped_did_port_and_definition_subset() {
        let did = "did:web:localhost%3A443:iam:test";
        let url = identifier("https://localhost", did);
        assert_eq!(issuer_did(&url).unwrap(), did);
        assert!(
            transport_url(&format!("{url}{OFFER}"))
                .unwrap()
                .contains("did%3Aweb%3Alocalhost%253A443")
        );
        let doc = json!({"@context":["a","b"],"type":["VC","Type"]});
        let mut def = json!({"@context":["a"],"type":["Type","VC"]});
        assert!(valid_definition(&def, true) && matches_definition(&doc, &def));
        def["type"] = json!(["Other", "VC"]);
        assert!(!matches_definition(&doc, &def));
        def["type"] = json!(["VC", "VC"]);
        assert!(!valid_definition(&def, false));
    }
}
