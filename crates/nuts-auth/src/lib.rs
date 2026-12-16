#![forbid(unsafe_code)]
//! IAM for the v6 node. The server and client share the local subject registry
//! and the guarded HTTP transport. Storage namespaces separate their state.
mod access;
mod credential;
mod jar;
mod metadata;
mod policy;
mod sealed;
mod service;
#[cfg(test)]
mod tests;
mod user;
mod verifier;
mod wallet;

use axum::{
    Json, Router,
    body::Bytes,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use moka::sync::Cache;
use nuts_core::{Config, Error, Outbound, Result, field};
use nuts_crypto::KeyStore;
use nuts_storage::Store;
use nuts_vcr::Vcr;
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};
use url::form_urlencoded;

/// auth/api/iam/api.go fixes v2 tokens at 15 minutes. The similarly named
/// legacy server option applies to v1 only.
const TOKEN_TTL: i64 = 900;
const CACHE_MARGIN: i64 = 30;
const VPTOKEN: &str = "vp_token-bearer";

#[derive(Clone)]
pub struct Auth(Arc<Inner>);
struct Inner {
    base: String,
    enabled: bool,
    strict: bool,
    skew: i64,
    db: Store,
    keys: KeyStore,
    vcr: Vcr,
    http: Outbound,
    policies: policy::Policies,
    issued: Cache<[u8; 32], Arc<access::Token>>,
    received: Cache<String, Arc<access::Received>>,
}
impl Auth {
    pub async fn new(
        config: &Config,
        db: Store,
        vcr: Vcr,
        keys: KeyStore,
        http: Outbound,
    ) -> Result<Self> {
        let policies = policy::Policies::load(config, &http).await?;
        let issued = Cache::builder()
            .time_to_live(Duration::from_secs(TOKEN_TTL as u64))
            .max_capacity(32 * 1024 * 1024)
            .weigher(|_: &[u8; 32], t: &Arc<access::Token>| t.weight())
            .build();
        let received = Cache::builder()
            .time_to_live(Duration::from_secs(TOKEN_TTL as u64))
            .max_capacity(4096)
            .build();
        Ok(Self(Arc::new(Inner {
            base: config.url().into(),
            enabled: config.flag("auth.authorizationendpoint.enabled"),
            strict: config.strict(),
            skew: config.integer("auth.clockskew").div_ceil(1000) as i64,
            db,
            vcr,
            keys,
            http,
            policies,
            issued,
            received,
        })))
    }
    fn issuer(&self, subject: &str) -> String {
        format!("{}/oauth2/{subject}", self.0.base)
    }
    async fn subject(&self, subject: &str) -> Result<String> {
        let vdr = &self.0.vcr.vdr;
        let result = if self.0.strict {
            vdr.active_subject_did(subject).await
        } else {
            vdr.subject_did(subject).await
        };
        result.map_err(|e| {
            if e.status == StatusCode::NOT_FOUND {
                Error::invalid("invalid_request - subject not found")
            } else {
                e
            }
        })
    }
    pub fn internal(&self) -> Router {
        Router::new()
            .route(
                "/internal/auth/v2/{subject}/request-user-access-token",
                post(user::request),
            )
            .route(
                "/internal/auth/v2/{subject}/request-credential",
                post(credential::request),
            )
            .route(
                "/internal/auth/v2/accesstoken/{session}",
                get(user::retrieve),
            )
            .route(
                "/internal/auth/v2/{subject}/request-service-access-token",
                post(service::request),
            )
            .route(
                "/internal/auth/v2/accesstoken/introspect",
                post(access::introspect),
            )
            .route(
                "/internal/auth/v2/accesstoken/introspect_extended",
                post(access::extended),
            )
            .route(
                "/internal/auth/v2/dpop/validate",
                post(access::validate_proof),
            )
            .route("/internal/auth/v2/dpop/{kid}", post(access::create_proof))
            .with_state(self.clone())
    }
    pub fn public(&self) -> Router {
        Router::new()
            .route("/oauth2/{subject}/authorize", get(wallet::authorize))
            .route(
                "/oauth2/{subject}/request.jwt/{id}",
                get(jar::get).post(jar::post),
            )
            .route("/oauth2/{subject}/user", get(user::landing))
            .route("/oauth2/{subject}/callback", get(user::callback))
            .route("/oauth2/{subject}/response", post(verifier::response))
            .route(
                "/.well-known/oauth-authorization-server/oauth2/{subject}",
                get(metadata::authorization),
            )
            .route(
                "/.well-known/openid-configuration/oauth2/{subject}",
                get(metadata::entity),
            )
            .route("/oauth2/{subject}/oauth-client", get(metadata::client))
            .route(
                "/oauth2/{subject}/presentation_definition",
                get(metadata::definition),
            )
            .route("/oauth2/{subject}/token", post(service::token))
            .with_state(self.clone())
    }
}

struct OAuth {
    code: &'static str,
    description: &'static str,
}
type OAuthResult<T> = std::result::Result<T, OAuth>;
impl OAuth {
    fn new(code: &'static str, description: &'static str) -> Self {
        Self { code, description }
    }
    fn invalid(msg: &'static str) -> Self {
        Self::new("invalid_request", msg)
    }
    fn server() -> Self {
        Self::new("server_error", "failed to process request")
    }
}
impl From<Error> for OAuth {
    fn from(e: Error) -> Self {
        if e.status.is_server_error() {
            Self::server()
        } else {
            Self::invalid("invalid or missing parameter")
        }
    }
}
impl IntoResponse for OAuth {
    fn into_response(self) -> Response {
        let status = if self.code == "server_error" {
            StatusCode::INTERNAL_SERVER_ERROR
        } else {
            StatusCode::BAD_REQUEST
        };
        (
            status,
            [(header::CACHE_CONTROL, "no-store")],
            Json(json!({"error":self.code,"error_description":self.description})),
        )
            .into_response()
    }
}
fn form_data(bytes: &[u8]) -> Result<Value> {
    let mut result = serde_json::Map::new();
    for (name, value) in form_urlencoded::parse(bytes) {
        if name.is_empty()
            || name.len() > 128
            || result.len() >= 64
            || result
                .insert(name.into_owned(), value.into_owned().into())
                .is_some()
        {
            return Err(Error::invalid("duplicate or invalid form parameter"));
        }
    }
    Ok(Value::Object(result))
}
fn form(headers: &HeaderMap, body: &Bytes) -> Result<Value> {
    if headers
        .get(header::CONTENT_TYPE)
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.split(';').next())
        != Some("application/x-www-form-urlencoded")
    {
        return Err(Error::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Content-Type MUST be set to application/x-www-form-urlencoded",
        ));
    }
    form_data(body)
}
fn use_dpop(body: &Value) -> Result<bool> {
    match body.get("token_type") {
        None => Ok(true),
        Some(Value::String(v)) if v.eq_ignore_ascii_case("dpop") => Ok(true),
        Some(Value::String(v)) if v.eq_ignore_ascii_case("bearer") => Ok(false),
        _ => Err(Error::invalid("unsupported token_type")),
    }
}
fn string_param<'a>(value: &'a Value, name: &str) -> Result<&'a str> {
    field(value, name).and_then(|s| {
        if s.len() > 4096 || s.chars().any(char::is_control) {
            Err(Error::invalid("invalid parameter"))
        } else {
            Ok(s)
        }
    })
}
