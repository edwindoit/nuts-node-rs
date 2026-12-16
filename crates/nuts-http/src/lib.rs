#![forbid(unsafe_code)]
//! Listener composition. Only the internal router can contain administrative routes.
mod access;
mod monitor;

use axum::{
    Json, Router,
    extract::{ConnectInfo, DefaultBodyLimit, MatchedPath, Request, State},
    http::{HeaderMap, StatusCode},
    middleware::{self, Next},
    response::Response,
    routing::post,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use monitor::Monitor;
use nuts_core::{BODY_LIMIT, Config, Error, Result, field};
use nuts_crypto::{KeyStore, decrypt, jwe_header};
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
use tokio_util::sync::CancellationToken;
use tower::limit::GlobalConcurrencyLimitLayer;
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
                .layer(GlobalConcurrencyLimitLayer::new(512))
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
        let run = |listener, router: Router| {
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(stop.clone().cancelled_owned())
            .into_future()
        };
        tokio::try_join!(run(internal, self.internal), run(public, self.public))?;
        Ok(())
    }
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
    m.record(status, elapsed);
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
async fn sign_jwt(State(keys): State<KeyStore>, Json(body): Json<Value>) -> Result<String> {
    let kid = field(&body, "kid")?;
    if !body["claims"].as_object().is_some_and(|o| !o.is_empty()) {
        return Err(Error::invalid("missing claims").at("SignJwt"));
    }
    keys.get(kid).await?.jwt(kid, &body["claims"])
}
async fn sign_jws(State(keys): State<KeyStore>, Json(mut body): Json<Value>) -> Result<String> {
    let mut headers = body["headers"].take();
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
    keys.get(kid)
        .await?
        .jws(headers, &payload, body["detached"] == true)
}
async fn decrypt_jwe(State(keys): State<KeyStore>, Json(body): Json<Value>) -> Result<Json<Value>> {
    let message = field(&body, "message")?;
    let header = jwe_header(message)?;
    let key = keys.get(field(&header, "kid")?).await?;
    let (headers, plaintext) = decrypt(&key, message)?;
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
