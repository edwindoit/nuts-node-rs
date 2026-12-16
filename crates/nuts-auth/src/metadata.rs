use super::{Auth, OAuth, OAuthResult, form_data};
use axum::{
    Json,
    extract::{Path, RawQuery, State},
    http::header,
    response::{IntoResponse, Response},
};
use nuts_core::{Cacheable, Error, Result, SPEC_VERSION, field, json_weight, now};
use nuts_crypto::strict_json;
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};
use url::Url;

use nuts_crypto::IAM_ALGORITHMS as ALGS;
fn formats() -> Value {
    json!({"jwt_vc_json":{"alg_values_supported":ALGS},"jwt_vp_json":{"alg_values_supported":ALGS},
      "ldp_vc":{"proof_type_values_supported":["JsonWebSignature2020"]},
      "ldp_vp":{"proof_type_values_supported":["JsonWebSignature2020"]}})
}
pub(super) fn provider(issuer: &str, enabled: bool) -> Value {
    let mut md = json!({"issuer":issuer,
        "response_types_supported":["code","vp_token"],"response_modes_supported":["query","direct_post"],
        "token_endpoint":format!("{issuer}/token"),"grant_types_supported":["authorization_code",super::VPTOKEN],
        "pre-authorized_grant_anonymous_access_supported":true,
        "presentation_definition_endpoint":format!("{issuer}/presentation_definition"),
        "presentation_definition_uri_supported":true,"vp_formats_supported":formats(),"vp_formats":formats(),
        "client_id_schemes_supported":["entity_id"],"did_methods_supported":["jwk","key","x509","web"],
        "dpop_signing_alg_values_supported":ALGS,"require_signed_request_object":true,
        "request_object_signing_alg_values_supported":ALGS});
    if enabled {
        md["authorization_endpoint"] = format!("{issuer}/authorize").into()
    }
    md
}
pub(super) fn client_metadata() -> Value {
    json!({"token_endpoint_auth_method":"none","grant_types":["authorization_code",super::VPTOKEN],
        "response_types":["code","vp_token"],"software_id":"nuts-node-rs","software_version":SPEC_VERSION,
        "vp_formats":formats(),"client_id_scheme":"entity_id"})
}
fn cached(body: impl IntoResponse) -> Response {
    ([(header::CACHE_CONTROL, "max-age=300")], body).into_response()
}
pub(super) async fn authorization(State(a): State<Auth>, Path(subject): Path<String>) -> Response {
    cached(Json(provider(&a.issuer(&subject), a.0.enabled)))
}
pub(super) async fn client(
    State(a): State<Auth>,
    Path(subject): Path<String>,
) -> OAuthResult<Response> {
    a.subject(&subject)
        .await
        .map_err(|_| OAuth::invalid("subject not found"))?;
    Ok(cached(Json(client_metadata())))
}
pub(super) async fn entity(State(a): State<Auth>, Path(subject): Path<String>) -> Result<Response> {
    let did = a
        .subject(&subject)
        .await
        .map_err(|e| e.at("OpenIDConfiguration"))?;
    let signer = a.0.vcr.vdr.signer(&did).await?;
    let issuer = a.issuer(&subject);
    let mut key = signer.key.public().jwk();
    key["kid"] = signer.kid.as_str().into();
    let t = now();
    let claims = json!({"iss":issuer,"sub":issuer,"iat":t,"exp":t+3600,"jwks":{"keys":[key]},
        "metadata":{"openid_provider":provider(&issuer,true)}});
    let token = signer.key.jwt(&signer.kid, &claims)?;
    Ok(cached((
        [(header::CONTENT_TYPE, "application/entity-statement+jwt")],
        token,
    )))
}
pub(super) async fn definition(
    State(a): State<Auth>,
    RawQuery(raw): RawQuery,
) -> OAuthResult<Response> {
    let params = form_data(raw.as_deref().unwrap_or_default().as_bytes())?;
    let Some(scope) = params["scope"].as_str() else {
        return Ok(Error::required_query("scope").into_response());
    };
    if scope.is_empty() {
        return Ok(cached(Json(json!({"id":"","input_descriptors":null}))));
    }
    let owner = params["wallet_owner_type"]
        .as_str()
        .unwrap_or("organization");
    let policy = a.0.policies.resolve(&a.0.http, scope).await?;
    policy.definition(owner)?;
    Ok(cached(Json(policy.raw[owner].clone())))
}
impl Auth {
    pub(super) fn well_known(&self, issuer: &str, name: &str) -> Result<Url> {
        let mut u = self.0.http.validate(issuer)?;
        if u.query().is_some() || u.fragment().is_some() {
            return Err(Error::invalid("invalid issuer"));
        }
        u.set_path(&format!("/.well-known/{name}{}", u.path()));
        Ok(u)
    }
    /// Do not forward credentials or signed requests across an unexpected origin.
    pub(super) fn endpoint(&self, issuer: &str, endpoint: &str) -> Result<Url> {
        let origin = self.0.http.validate(issuer)?.origin();
        let target = self.0.http.validate(endpoint)?;
        if origin != target.origin() {
            return Err(Error::invalid("endpoint origin does not match issuer"));
        }
        Ok(target)
    }
    pub(super) async fn metadata(&self, issuer: &str) -> Result<Arc<Value>> {
        self.0
            .http
            .public_resource(issuer, self.fetch_metadata(issuer))
            .await
    }
    async fn fetch_metadata(&self, issuer: &str) -> Result<Cacheable<Value>> {
        let url = self.well_known(issuer, "oauth-authorization-server")?;
        let reply = self.0.http.get(url.as_str()).await?.success()?;
        let md = strict_json(&reply.body)?;
        if field(&md, "issuer")? != issuer {
            return Err(Error::upstream("metadata issuer mismatch"));
        }
        for key in [
            "token_endpoint",
            "authorization_endpoint",
            "presentation_definition_endpoint",
        ] {
            if let Some(value) = md.get(key) {
                self.endpoint(
                    issuer,
                    value
                        .as_str()
                        .ok_or_else(|| Error::upstream("invalid endpoint"))?,
                )?;
            }
        }
        let weight = json_weight(&md);
        Ok(reply.public(md, weight, Duration::from_secs(300)))
    }
}
