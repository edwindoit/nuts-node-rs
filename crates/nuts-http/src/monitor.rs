use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use nuts_core::{Config, Result, SPEC_COMMIT, SPEC_VERSION};
use nuts_crypto::KeyStore;
use nuts_pki::Pki;
use nuts_storage::Store;
use serde_json::json;
use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

pub struct Monitor {
    start: Instant,
    db: Store,
    keys: KeyStore,
    pki: Pki,
    config: Arc<Config>,
    requests: AtomicU64,
    failures: AtomicU64,
    duration_us: AtomicU64,
}
impl Monitor {
    pub fn new(db: Store, keys: KeyStore, pki: Pki, config: Arc<Config>) -> Self {
        Self {
            start: Instant::now(),
            db,
            keys,
            pki,
            config,
            requests: AtomicU64::default(),
            failures: AtomicU64::default(),
            duration_us: AtomicU64::default(),
        }
    }
    pub fn record(&self, status: StatusCode, elapsed: Duration) {
        self.requests.fetch_add(1, Ordering::Relaxed);
        self.duration_us
            .fetch_add(elapsed.as_micros() as u64, Ordering::Relaxed);
        if status.is_server_error() {
            self.failures.fetch_add(1, Ordering::Relaxed);
        }
    }
    pub fn status(self: &Arc<Self>) -> Router {
        Router::new()
            .route("/status", get(|| async { "OK" }))
            .route("/status/diagnostics", get(diagnostics))
            .with_state(self.clone())
    }
    pub fn internal(self: &Arc<Self>) -> Router {
        Router::new()
            .route("/metrics", get(metrics))
            .route("/health", get(health))
            .with_state(self.clone())
    }
    pub fn logging(&self) -> bool {
        self.config.get("http.log") != "nothing"
    }
    pub fn tracing(&self) -> bool {
        !self.config.get("tracing.endpoint").is_empty()
    }
    pub fn client_header(&self) -> &str {
        self.config.get("http.clientipheader")
    }
}

async fn health(State(m): State<Arc<Monitor>>) -> Response {
    let (storage, crypto) = tokio::join!(m.db.healthy(), m.keys.healthy());
    let state = |ok| if ok { "UP" } else { "DOWN" };
    let kind = if m.config.get("crypto.storage") == "sql" {
        "crypto.sql"
    } else {
        "crypto.filesystem"
    };
    let mut details = json!({"storage.sql":{"status":state(storage)},"storage.session":{"status":state(storage)},(kind):{"status":state(crypto)}});
    let stale = m.pki.crls_stale();
    details["pki.crl"] = json!({"status":if stale {"UNKNOWN"}else{"UP"}});
    if m.pki.enabled() {
        details["pki.denylist"] = json!({"status":if m.pki.stale(){"UNKNOWN"}else{"UP"}})
    }
    let (code, status) = if !storage || !crypto {
        (StatusCode::SERVICE_UNAVAILABLE, "DOWN")
    } else if stale || m.pki.stale() {
        (StatusCode::OK, "UNKNOWN")
    } else {
        (StatusCode::OK, "UP")
    };
    (code, Json(json!({"status":status,"details":details}))).into_response()
}
async fn diagnostics(State(m): State<Arc<Monitor>>, headers: HeaderMap) -> Result<Response> {
    let counts:(i64,i64,i64,i64,i64)=sqlx::query_as("SELECT (SELECT COUNT(*) FROM did),(SELECT COUNT(*) FROM credential),(SELECT COUNT(*) FROM issued_credential),(SELECT COUNT(*) FROM wallet_credential),(SELECT COUNT(*) FROM status_list_entry)").fetch_one(m.db.pool()).await?;
    let elapsed = m.start.elapsed().as_secs();
    let service = match m.config.get("tracing.servicename") {
        "" => "nuts-node",
        n => n,
    };
    let mut data = json!({
        "status":{"git_commit":SPEC_COMMIT,"software_version":SPEC_VERSION,"os_arch":format!("{}/{}",std::env::consts::OS,std::env::consts::ARCH),"uptime":elapsed*1_000_000_000u64,"implementation":"nuts-node-rs"},
        "tracing":{"tracing":{"enabled":m.tracing(),"endpoint":m.config.get("tracing.endpoint"),"insecure":m.config.flag("tracing.insecure"),"service_name":service}},
        "vdr":{"did_documents_count":counts.0},
        "vcr":{"credential_count":counts.1,"issuer":{"issued_credentials_count":counts.2,"revoked_credentials_count":counts.4},"wallet_credential_count":{"credential_count":counts.3}}
    });
    let accept = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if accept.contains("application/json") {
        return Ok(Json(data).into_response());
    }
    data["status"]["uptime"] = humantime::format_duration(Duration::from_secs(elapsed))
        .to_string()
        .into();
    let content = if accept.contains("application/yaml") {
        "application/yaml"
    } else {
        "text/plain; charset=UTF-8"
    };
    Ok((
        [(header::CONTENT_TYPE, content)],
        serde_yaml_ng::to_string(&data).map_err(|_| nuts_core::Error::internal())?,
    )
        .into_response())
}
async fn metrics(State(m): State<Arc<Monitor>>) -> impl IntoResponse {
    let total = m.requests.load(Ordering::Relaxed);
    let elapsed = m.duration_us.load(Ordering::Relaxed) as f64 / 1e6;
    let errors = m.failures.load(Ordering::Relaxed);
    let uptime = m.start.elapsed().as_secs();
    let connections = m.db.pool().size();
    let text = format!(
        "# TYPE nuts_build_info gauge\nnuts_build_info{{version=\"{SPEC_VERSION}\",implementation=\"rust\"}} 1\n# TYPE nuts_uptime_seconds gauge\nnuts_uptime_seconds {uptime}\n# TYPE http_requests_total counter\nhttp_requests_total {total}\n# TYPE http_request_duration_seconds summary\nhttp_request_duration_seconds_sum {elapsed}\nhttp_request_duration_seconds_count {total}\n# TYPE http_server_errors_total counter\nhttp_server_errors_total {errors}\n# TYPE nuts_sql_connections gauge\nnuts_sql_connections {connections}\n"
    );
    (
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        text,
    )
}
