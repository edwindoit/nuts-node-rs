//! Signed authorization request objects and OpenID entity statements.
use super::{Auth, OAuth, OAuthResult, form, metadata, service::sender_matches, string_param};
use axum::{
    body::Bytes,
    extract::{Path, State},
    http::{HeaderMap, header},
    response::{IntoResponse, Response},
};
use nuts_core::{Error, Result, digest, field, now, random_token, secret_eq, values};
use nuts_crypto::{Compact, PublicKey, check_times, strict_json};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use url::Url;

pub(super) const SELF_ISSUED: &str = "https://self-issued.me/v2";
const JAR_TTL: i64 = 900;
#[derive(Serialize, Deserialize)]
struct RequestObject {
    claims: Value,
    method: String,
}
pub(super) struct Verified {
    pub params: Value,
    pub provider: Value,
}

fn request_error() -> OAuth {
    OAuth::new(
        "invalid_request_object",
        "invalid signed authorization request",
    )
}
fn url_error() -> OAuth {
    OAuth::new("invalid_request_uri", "failed to get Request Object")
}
fn bad_entity() -> Error {
    Error::invalid("invalid signed entity statement")
}
pub(super) fn query(url: &str, items: &[(&str, &str)]) -> Result<String> {
    let mut u = Url::parse(url)?;
    for (name, value) in items {
        if u.query_pairs().any(|(key, _)| key == *name) {
            return Err(Error::invalid("ambiguous URL parameter"));
        }
        u.query_pairs_mut().append_pair(name, value);
    }
    Ok(u.into())
}
impl Auth {
    /// Only a key that is authorized by the DID and listed in the signed
    /// configuration obtained from the client origin can sign its JAR.
    async fn verified_entity(&self, client: &str, kid: &str, signer: &PublicKey) -> Result<Value> {
        let url = self.well_known(client, "openid-configuration")?;
        let reply = self.0.http.get(url.as_str()).await?.success()?;
        let raw = std::str::from_utf8(&reply.body).map_err(|_| bad_entity())?;
        let signed = Compact::parse(raw.trim())?;
        let entity_kid = signed.kid()?;
        let did = entity_kid.split_once('#').ok_or_else(bad_entity)?.0;
        if !sender_matches(did, client) {
            return Err(bad_entity());
        }
        let key = self
            .0
            .vcr
            .vdr
            .key(entity_kid, "assertionMethod", Some(&signed.header))
            .await?;
        let entity = signed.claims(&key)?;
        check_times(&entity, self.0.skew, true)?;
        let issued = entity["iat"].as_i64().ok_or_else(bad_entity)?;
        if issued < now() - 3600 - self.0.skew
            || entity["exp"].as_i64().is_none_or(|t| t > issued + 3600)
            || entity["iss"] != client
            || entity["sub"] != client
        {
            return Err(bad_entity());
        }
        let keys = values(&entity["jwks"]["keys"]);
        if keys.len() > 32 {
            return Err(bad_entity());
        }
        for (reference, public) in [(kid, signer), (entity_kid, &key)] {
            let mut matching = keys.iter().filter(|k| k["kid"] == reference);
            let jwk = matching.next().ok_or_else(bad_entity)?;
            if matching.next().is_some()
                || !secret_eq(
                    &PublicKey::from_jwk(jwk)?.thumbprint(),
                    &public.thumbprint(),
                )
            {
                return Err(bad_entity());
            }
        }
        let provider = &entity["metadata"]["openid_provider"];
        if provider["issuer"] != client {
            return Err(bad_entity());
        }
        if let Some(s) = provider["authorization_endpoint"].as_str() {
            self.endpoint(client, s)?;
        }
        Ok(provider.clone())
    }

    pub(super) async fn create_request(
        &self,
        subject: &str,
        provider: &Value,
        mut claims: Value,
    ) -> OAuthResult<String> {
        let did = self.subject(subject).await?;
        let issuer = field(provider, "issuer")?;
        let own = self.issuer(subject);
        let authz = field(provider, "authorization_endpoint")?;
        if !values(&provider["client_id_schemes_supported"])
            .iter()
            .any(|s| s == "entity_id")
        {
            return Err(OAuth::invalid(
                "authorization server does not support entity_id",
            ));
        }
        let method = if issuer == SELF_ISSUED {
            if authz != "openid4vp:" {
                return Err(request_error());
            }
            "post"
        } else {
            self.endpoint(issuer, authz)?;
            claims["aud"] = json!([issuer]);
            "get"
        };
        let request_id = random_token();
        let uri = format!("{own}/request.jwt/{request_id}");
        let mut target = Url::parse(authz).map_err(|_| request_error())?;
        if target.query().is_some() {
            return Err(request_error());
        }
        {
            let mut q = target.query_pairs_mut();
            q.append_pair("client_id", &own)
                .append_pair("request_uri", &uri)
                .append_pair("request_uri_method", method);
            if provider["require_signed_request_object"] != true {
                for (key, value) in claims.as_object().ok_or_else(request_error)? {
                    if let Some(v) = value.as_str() {
                        q.append_pair(key, v);
                    }
                }
            }
        }
        claims["client_id"] = own.into();
        claims["iss"] = did.into();
        let ro = RequestObject {
            method: method.into(),
            claims,
        };
        if !self
            .0
            .db
            .claim("iam.jar", &request_id, &ro, now() + JAR_TTL)
            .await?
        {
            return Err(OAuth::server());
        }
        Ok(target.into())
    }

    async fn serve_request(
        &self,
        subject: &str,
        id: &str,
        method: &str,
        body: Value,
    ) -> OAuthResult<Response> {
        let mut ro = self
            .0
            .db
            .take::<RequestObject>("iam.jar", id)
            .await?
            .ok_or_else(|| OAuth::invalid("request object not found"))?;
        if ro.claims["client_id"] != self.issuer(subject) {
            return Err(OAuth::invalid("client_id does not match request"));
        }
        if method != ro.method {
            return Err(OAuth::invalid("incorrect request_uri_method"));
        }
        if method == "post" {
            if let Some(s) = body["wallet_metadata"].as_str() {
                let wallet = strict_json(s.as_bytes())?;
                if let Some(issuer) = wallet["issuer"].as_str().filter(|i| *i != SELF_ISSUED) {
                    self.0.http.validate(issuer)?;
                    ro.claims["aud"] = json!([issuer]);
                }
            }
            if body.get("wallet_nonce").is_some() {
                ro.claims["wallet_nonce"] = string_param(&body, "wallet_nonce")?.into();
            }
        }
        let signer = self.0.vcr.vdr.signer(field(&ro.claims, "iss")?).await?;
        let issued = now();
        ro.claims["iat"] = issued.into();
        ro.claims["exp"] = (issued + 60).into();
        ro.claims["jti"] = random_token().into();
        let token = signer.key.jwt(&signer.kid, &ro.claims)?;
        Ok((
            [
                (header::CONTENT_TYPE, "application/oauth-authz-req+jwt"),
                (header::CACHE_CONTROL, "no-store"),
            ],
            token,
        )
            .into_response())
    }
    async fn fetch_request(
        &self,
        query: &Value,
        expected: &str,
        client: &str,
    ) -> OAuthResult<(String, Option<String>)> {
        let uri = field(query, "request_uri")?;
        self.endpoint(client, uri).map_err(|_| url_error())?;
        let mut nonce = None;
        let request = match query["request_uri_method"].as_str().unwrap_or("get") {
            "get" => self.0.http.request(Method::GET, uri)?,
            "post" => {
                let mut meta = metadata::provider(expected, true);
                if expected == SELF_ISSUED {
                    meta["authorization_endpoint"] = "openid4vp:".into();
                    if let Some(m) = meta.as_object_mut() {
                        m.remove("token_endpoint");
                        m.remove("presentation_definition_endpoint");
                    }
                }
                let generated = random_token();
                let form = [
                    ("wallet_metadata", meta.to_string()),
                    ("wallet_nonce", generated.clone()),
                ];
                nonce = Some(generated);
                self.0.http.request(Method::POST, uri)?.form(&form)
            }
            _ => {
                return Err(OAuth::new(
                    "invalid_request_uri_method",
                    "unsupported request_uri_method",
                ));
            }
        };
        let res = self
            .0
            .http
            .send(request)
            .await
            .and_then(|r| r.success())
            .map_err(|_| url_error())?;
        let raw = std::str::from_utf8(&res.body)
            .map_err(|_| url_error())?
            .trim()
            .to_owned();
        Ok((raw, nonce))
    }
    pub(super) async fn verify_request(
        &self,
        query: &Value,
        expected: &str,
    ) -> OAuthResult<Verified> {
        let client = string_param(query, "client_id")?;
        self.0.http.validate(client)?;
        let inline = query.get("request").is_some();
        let (raw, nonce) = match (inline, query.get("request_uri").is_some()) {
            (true, true) => {
                return Err(OAuth::invalid(
                    "request and request_uri are mutually exclusive",
                ));
            }
            (true, false) => (field(query, "request")?.to_owned(), None),
            (false, true) => self.fetch_request(query, expected, client).await?,
            _ => return Err(OAuth::invalid("signed request object required")),
        };
        let signed = Compact::parse(&raw).map_err(|_| request_error())?;
        let kid = signed.kid().map_err(|_| request_error())?;
        let signer = kid.split_once('#').ok_or_else(request_error)?.0;
        if !sender_matches(signer, client) {
            return Err(request_error());
        }
        let key = self
            .0
            .vcr
            .vdr
            .key(kid, "assertionMethod", Some(&signed.header))
            .await
            .map_err(|_| request_error())?;
        let params = signed.claims(&key).map_err(|_| request_error())?;
        // Go's one-use request_uri produces an otherwise untimed object.
        // Inline objects always require a time window.
        check_times(&params, self.0.skew, inline).map_err(|_| request_error())?;
        let audiences = values(&params["aud"]);
        if params["client_id"] != client
            || params["iss"] != signer
            || !(expected == SELF_ISSUED && audiences.is_empty()
                || audiences.len() == 1 && audiences[0] == expected)
            || params["iat"]
                .as_i64()
                .is_some_and(|t| t < now() - JAR_TTL - self.0.skew)
            || params["exp"]
                .as_i64()
                .is_some_and(|t| t > now() + JAR_TTL + self.0.skew)
            || nonce.is_some_and(|v| {
                params["wallet_nonce"]
                    .as_str()
                    .is_none_or(|n| !secret_eq(n, &v))
            })
        {
            return Err(request_error());
        }
        let provider = self
            .verified_entity(client, kid, &key)
            .await
            .map_err(|_| request_error())?;
        let replay = if let Some(id) = params.get("jti") {
            let jti = id
                .as_str()
                .filter(|s| !s.is_empty() && s.len() <= 256)
                .ok_or_else(request_error)?;
            format!("{signer}#{jti}")
        } else {
            digest(&raw)
        };
        self.0
            .db
            .once("iam.jar.used", &replay, now() + JAR_TTL + self.0.skew)
            .await
            .map_err(|_| request_error())?;
        Ok(Verified { params, provider })
    }
}
pub(super) async fn get(
    State(a): State<Auth>,
    Path((subject, id)): Path<(String, String)>,
) -> OAuthResult<Response> {
    a.serve_request(&subject, &id, "get", Value::Null).await
}
pub(super) async fn post(
    State(a): State<Auth>,
    Path((subject, id)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> OAuthResult<Response> {
    let values = if body.is_empty() {
        Value::Null
    } else {
        form(&headers, &body)?
    };
    a.serve_request(&subject, &id, "post", values).await
}
