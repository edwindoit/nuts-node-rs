#![forbid(unsafe_code)]
//! Listener composition. Only the internal router can contain administrative routes.
mod access;
mod monitor;
mod serve;

use axum::{
    Json, Router,
    extract::{ConnectInfo, DefaultBodyLimit, MatchedPath, Request, State},
    http::{HeaderMap, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::post,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use monitor::Monitor;
use nuts_core::{BODY_LIMIT, Config, Error, JsonBody, Result, field};
use nuts_crypto::{EncryptedMessage, KeyStore};
use nuts_pki::Pki;
use nuts_storage::Store;
use opentelemetry::{global, propagation::Extractor};
use serde_json::{Value, json};
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tower_http::{limit::RequestBodyLimitLayer, timeout::TimeoutLayer};
use tracing::Instrument;
use tracing_opentelemetry::OpenTelemetrySpanExt;

#[derive(Default)]
pub struct Routes {
    pub internal: Router,
    pub public: Router,
}
impl Routes {
    pub fn merge(self, internal: Router, public: Router) -> Self {
        Self {
            internal: self.internal.merge(internal),
            public: self.public.merge(public),
        }
    }
    pub async fn assemble(
        self,
        cfg: Arc<Config>,
        db: Store,
        keys: KeyStore,
        pki: Pki,
    ) -> Result<Self> {
        let monitor = Arc::new(Monitor::new(db, keys.clone(), pki, cfg.clone()));
        let mut protected = self.internal.merge(crypto(keys));
        if let Some(auth) = access::Access::load(&cfg).await? {
            protected = protected.route_layer(middleware::from_fn_with_state(
                Arc::new(auth),
                access::authorize,
            ));
        }
        let internal = protected.merge(monitor.status()).merge(monitor.internal());
        let public = self.public.merge(monitor.status());
        let layers = |r: Router| {
            r.layer(DefaultBodyLimit::max(BODY_LIMIT))
                .layer(RequestBodyLimitLayer::new(BODY_LIMIT))
                .layer(TimeoutLayer::with_status_code(
                    StatusCode::REQUEST_TIMEOUT,
                    Duration::from_secs(35),
                ))
                .layer(middleware::from_fn_with_state(
                    Arc::new(Semaphore::new(512)),
                    admit,
                ))
                .layer(middleware::from_fn_with_state(monitor.clone(), observe))
        };
        Ok(Self {
            internal: layers(internal),
            public: layers(public),
        })
    }
    pub async fn serve(self, cfg: &Config, stop: CancellationToken) -> Result<()> {
        // Bind both before accepting requests. A partial startup must not
        // leave a public listener advertising a failed node.
        let internal = TcpListener::bind(cfg.address("http.internal.address")).await?;
        let public = TcpListener::bind(cfg.address("http.public.address")).await?;
        tracing::info!(internal=%internal.local_addr()?,public=%public.local_addr()?,"listening");
        tokio::join!(
            serve::serve(internal, self.internal, stop.clone()),
            serve::serve(public, self.public, stop)
        );
        Ok(())
    }
}
/// Reject excess streams without buffering additional request bodies.
async fn admit(State(capacity): State<Arc<Semaphore>>, req: Request, next: Next) -> Response {
    let Ok(_permit) = capacity.try_acquire() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    next.run(req).await
}
struct ContextHeaders<'a>(&'a HeaderMap);
impl Extractor for ContextHeaders<'_> {
    fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key)?.to_str().ok()
    }
    fn keys(&self) -> Vec<&str> {
        self.0.keys().map(|k| k.as_str()).collect()
    }
}
fn origin(req: &Request, name: &str) -> Option<IpAddr> {
    let socket = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|s| s.0.ip());
    let private = |ip: IpAddr| {
        ip.is_loopback()
            || match ip.to_canonical() {
                IpAddr::V4(v) => v.is_private() || v.is_link_local(),
                IpAddr::V6(v) => v.is_unique_local() || v.is_unicast_link_local(),
            }
    };
    if name.is_empty() || !socket.is_some_and(private) {
        return socket;
    }
    let Some(header) = req.headers().get(name).and_then(|v| v.to_str().ok()) else {
        return socket;
    };
    if name.eq_ignore_ascii_case("x-forwarded-for") {
        header
            .rsplit(',')
            .filter_map(|s| s.trim().parse::<IpAddr>().ok())
            .find(|ip| !private(*ip))
            .or(socket)
    } else {
        header.trim().parse().ok().or(socket)
    }
}
async fn observe(State(m): State<Arc<Monitor>>, req: Request, next: Next) -> Response {
    let start = Instant::now();
    let method = req.method().clone();
    let route = req.extensions().get::<MatchedPath>().cloned();
    let path = route
        .as_ref()
        .map(MatchedPath::as_str)
        .unwrap_or("<unmatched>");
    let monitor = matches!(
        path,
        "/status" | "/status/diagnostics" | "/health" | "/metrics"
    );
    let source = origin(&req, m.client_header());
    let span = if !monitor && m.tracing() {
        let span = tracing::info_span!(target: "nuts_http::request", "http.request",http.request.method=%method,http.route=path,http.response.status_code=tracing::field::Empty,otel.kind="server");
        let parent = global::get_text_map_propagator(|p| p.extract(&ContextHeaders(req.headers())));
        let _ = span.set_parent(parent);
        span
    } else {
        tracing::Span::none()
    };
    let response = next.run(req).instrument(span.clone()).await;
    let status = response.status();
    span.record("http.response.status_code", status.as_u16());
    let elapsed = start.elapsed();
    m.record(status, elapsed, path == "/metrics");
    if !monitor && (m.logging() || path.starts_with("/internal")) {
        // Never log path captures, query strings, credentials or body bytes.
        tracing::info!(target:"audit",event="HTTPRequest",method=%method,route=path,source=?source,status=status.as_u16(),elapsed_us=elapsed.as_micros() as u64);
    }
    response
}

fn crypto(keys: KeyStore) -> Router {
    Router::new()
        .route("/internal/crypto/v1/sign_jwt", post(sign_jwt))
        .route("/internal/crypto/v1/sign_jws", post(sign_jws))
        .route("/internal/crypto/v1/decrypt_jwe", post(decrypt_jwe))
        .with_state(keys)
}
/// Match the registered claim conversion in crypto/jwx.go. The generic
/// signer used for custom protocol payloads preserves their wire format.
fn normalize_claims(claims: &mut Value) -> Result<()> {
    let bad = || Error::invalid("invalid JWT claim").at("SignJwt");
    let map = claims
        .as_object_mut()
        .filter(|o| !o.is_empty())
        .ok_or_else(|| Error::invalid("missing claims").at("SignJwt"))?;
    for name in ["iss", "sub", "jti"] {
        if map.get(name).is_some_and(|v| !v.is_string()) {
            return Err(bad());
        }
    }
    if let Some(aud) = map.get_mut("aud") {
        if aud.is_string() {
            *aud = Value::Array(vec![aud.take()]);
        } else if !aud
            .as_array()
            .is_some_and(|v| v.iter().all(Value::is_string))
        {
            return Err(bad());
        }
    }
    for name in ["iat", "exp", "nbf"] {
        if let Some(v) = map.get_mut(name) {
            let time = match v {
                Value::Number(_) if v.is_i64() => continue,
                Value::Number(_) => v.as_f64(),
                Value::String(s) => s
                    .parse::<f64>()
                    .ok()
                    .or_else(|| nuts_core::parse_time(s).ok().map(|n| n as f64)),
                _ => None,
            }
            .filter(|n| n.is_finite() && *n >= i64::MIN as f64 && *n < i64::MAX as f64)
            .ok_or_else(bad)?;
            *v = (time.floor() as i64).into();
        }
    }
    Ok(())
}
async fn sign_jwt(State(keys): State<KeyStore>, JsonBody(mut body): JsonBody) -> Result<String> {
    let claims = body
        .get_mut("claims")
        .ok_or_else(|| Error::invalid("missing claims").at("SignJwt"))?;
    normalize_claims(claims)?;
    let kid = field(&body, "kid")?;
    keys.get(kid).await?.jwt(kid, &body["claims"])
}
async fn sign_jws(State(keys): State<KeyStore>, JsonBody(mut body): JsonBody) -> Result<String> {
    let mut headers = body
        .get_mut("headers")
        .map(Value::take)
        .ok_or_else(|| Error::invalid("missing headers"))?;
    if !headers.is_object() {
        return Err(Error::invalid("missing headers"));
    }
    let kid = field(&body, "kid")?;
    headers["kid"] = kid.into();
    let payload = STANDARD
        .decode(
            body["payload"]
                .as_str()
                .ok_or_else(|| Error::invalid("missing payload"))?,
        )
        .map_err(|_| Error::invalid("invalid payload"))?;
    let detached = match body.get("detached") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(v)) => *v,
        _ => return Err(Error::invalid("detached must be a boolean").at("SignJws")),
    };
    keys.get(kid).await?.jws(headers, &payload, detached)
}
async fn decrypt_jwe(
    State(keys): State<KeyStore>,
    JsonBody(body): JsonBody,
) -> Result<Json<Value>> {
    let message = field(&body, "message")?;
    let message = EncryptedMessage::parse(message)?;
    let key = keys.get(message.kid()?).await?;
    let (mut headers, plaintext) = message.decrypt(&key)?;
    // jwx returns agreement party information as byte arrays. Go's JSON
    // encoder represents these with padded base64 in the API response.
    for name in ["apu", "apv"] {
        if let Some(value) = headers.get_mut(name) {
            let encoded = value
                .as_str()
                .ok_or_else(|| Error::invalid("invalid agreement info"))?;
            *value = STANDARD.encode(nuts_core::unb64(encoded)?).into();
        }
    }
    Ok(Json(
        json!({"headers":headers,"body":STANDARD.encode(plaintext.as_slice())}),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use tower::ServiceExt;
    #[tokio::test]
    async fn rejects_excess_requests_without_waiting_for_a_slot() {
        let cap = Arc::new(Semaphore::new(1));
        let router = Router::new()
            .route("/", axum::routing::get(|| async { "ready" }))
            .layer(middleware::from_fn_with_state(cap.clone(), admit));
        let first = cap.acquire().await.unwrap();
        let response = router
            .clone()
            .oneshot(Request::new(Body::empty()))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        drop(first);
        let response = router.oneshot(Request::new(Body::empty())).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }
    #[tokio::test]
    async fn exposure_and_limits() {
        let tmp = tempfile::tempdir().unwrap();
        let (_, cfg) = Config::load(
            [
                "server",
                "--strictmode=false",
                "--url=http://localhost",
                "--pki.denylist.url=",
                "--datadir",
                tmp.path().to_str().unwrap(),
            ]
            .map(str::to_string),
            [],
        )
        .await
        .unwrap();
        let db = Store::memory().await.unwrap();
        let keys = KeyStore::open(&cfg, db.clone()).await.unwrap();
        let pki = Pki::from_config(&cfg).await.unwrap();
        let routers = Routes::default()
            .assemble(Arc::new(cfg), db, keys, pki)
            .await
            .unwrap();
        for (router, path, expected) in [
            (&routers.public, "/health", 404),
            (&routers.public, "/metrics", 404),
            (&routers.public, "/internal/crypto/v1/sign_jwt", 404),
            (&routers.public, "/status", 200),
            (&routers.internal, "/status", 200),
            (&routers.internal, "/status/diagnostics", 200),
            (&routers.internal, "/health", 200),
            (&routers.internal, "/metrics", 200),
        ] {
            let response = router
                .clone()
                .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status().as_u16(), expected, "{path}");
        }
        let ambiguous = Request::post("/internal/crypto/v1/sign_jwt")
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"kid":"secret-value","kid":"other","claims":{"iss":"one"}}"#,
            ))
            .unwrap();
        let reply = routers.internal.clone().oneshot(ambiguous).await.unwrap();
        assert_eq!(reply.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let body = axum::body::to_bytes(reply.into_body(), 1024).await.unwrap();
        assert!(!String::from_utf8_lossy(&body).contains("secret-value"));
        let too_large = Request::builder()
            .uri("/internal/crypto/v1/sign_jwt")
            .method("POST")
            .header("content-type", "application/json")
            .header("content-length", BODY_LIMIT + 1)
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            routers.internal.oneshot(too_large).await.unwrap().status(),
            StatusCode::PAYLOAD_TOO_LARGE
        );
    }
}
