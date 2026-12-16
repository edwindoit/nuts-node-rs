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
    started_at: i64,
    scrape_in_flight: AtomicU64,
    scrape_results: [AtomicU64; 3],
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
            started_at: nuts_core::now(),
            scrape_in_flight: AtomicU64::default(),
            scrape_results: Default::default(),
            db,
            keys,
            pki,
            config,
            requests: AtomicU64::default(),
            failures: AtomicU64::default(),
            duration_us: AtomicU64::default(),
        }
    }
    pub fn record(&self, status: StatusCode, elapsed: Duration, scrape: bool) {
        if scrape {
            let category = match status {
                StatusCode::OK => Some(0),
                StatusCode::INTERNAL_SERVER_ERROR => Some(1),
                StatusCode::SERVICE_UNAVAILABLE => Some(2),
                _ => None,
            };
            if let Some(i) = category {
                self.scrape_results[i].fetch_add(1, Ordering::Relaxed);
            }
        }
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
fn platform() -> String {
    let os = match std::env::consts::OS {
        "macos" => "darwin",
        other => other,
    };
    let arch = match std::env::consts::ARCH {
        "aarch64" => "arm64",
        "x86_64" => "amd64",
        "x86" => "386",
        other => other,
    };
    format!("{os}/{arch}")
}

async fn diagnostics(State(m): State<Arc<Monitor>>, headers: HeaderMap) -> Result<Response> {
    // The distributed registry, the issuer and private wallet have separate
    // counters. Counting the shared credential table mixes these populations
    // and also counts credentials seen only through Discovery.
    let counts: (i64, i64, i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT COUNT(*) FROM did),
                (SELECT COUNT(*) FROM nuts_registry),
                (SELECT COUNT(*) FROM issued_credential),
                (SELECT COUNT(*) FROM wallet_credential),
                (SELECT COUNT(*) FROM status_list_entry)",
    )
    .fetch_one(m.db.pool())
    .await?;
    let elapsed = m.start.elapsed().as_secs();
    let service = match m.config.get("tracing.servicename") {
        "" => "nuts-node",
        n => n,
    };
    let mut data = json!({
        "status":{"git_commit":SPEC_COMMIT,"software_version":SPEC_VERSION,"os_arch":platform(),"uptime":elapsed*1_000_000_000u64,"implementation":"nuts-node-rs"},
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
struct Scrape<'a>(&'a AtomicU64);
impl Drop for Scrape<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
async fn process_metrics(text: &mut String) {
    use rustix::{
        process::{Resource, getrlimit},
        time::{ClockId, clock_gettime},
    };
    use std::fmt::Write;
    let cpu = clock_gettime(ClockId::ProcessCPUTime);
    let secs = cpu.tv_sec as f64 + cpu.tv_nsec as f64 / 1e9;
    let _ = writeln!(
        text,
        "# TYPE process_cpu_seconds_total counter\nprocess_cpu_seconds_total {secs}"
    );
    for (name, resource) in [
        ("process_max_fds", Resource::Nofile),
        ("process_virtual_memory_max_bytes", Resource::As),
    ] {
        let value = getrlimit(resource)
            .current
            .map_or_else(|| "+Inf".to_string(), |n| n.to_string());
        let _ = writeln!(text, "# TYPE {name} gauge\n{name} {value}");
    }
    let dir = if cfg!(target_os = "linux") {
        "/proc/self/fd"
    } else {
        "/dev/fd"
    };
    if let Ok(mut reader) = tokio::fs::read_dir(dir).await {
        let mut count = 0usize;
        loop {
            match reader.next_entry().await {
                Ok(Some(_)) => count += 1,
                Ok(None) => break,
                Err(_) => return,
            }
        }
        // Exclude the directory descriptor held by this collector.
        let _ = writeln!(
            text,
            "# TYPE process_open_fds gauge\nprocess_open_fds {}",
            count.saturating_sub(1)
        );
    }
}

async fn metrics(State(m): State<Arc<Monitor>>) -> impl IntoResponse {
    m.scrape_in_flight.fetch_add(1, Ordering::Relaxed);
    let _current = Scrape(&m.scrape_in_flight);
    let total = m.requests.load(Ordering::Relaxed);
    let elapsed = m.duration_us.load(Ordering::Relaxed) as f64 / 1e6;
    let errors = m.failures.load(Ordering::Relaxed);
    let uptime = m.start.elapsed().as_secs();
    let connections = m.db.pool().size();
    let idle = m.db.pool().num_idle();
    let active = m.scrape_in_flight.load(Ordering::Relaxed);
    let started = m.started_at;
    let [success, failure, busy] = m
        .scrape_results
        .each_ref()
        .map(|n| n.load(Ordering::Relaxed));
    let mut text = format!(
        "# TYPE nuts_build_info gauge
nuts_build_info{{version=\"{SPEC_VERSION}\",implementation=\"rust\"}} 1
# TYPE nuts_uptime_seconds gauge
nuts_uptime_seconds {uptime}
# TYPE http_requests_total counter
http_requests_total {total}
# TYPE http_request_duration_seconds summary
http_request_duration_seconds_sum {elapsed}
http_request_duration_seconds_count {total}
# TYPE http_server_errors_total counter
http_server_errors_total {errors}
# TYPE nuts_sql_connections gauge
nuts_sql_connections {connections}
# TYPE nuts_sql_idle_connections gauge
nuts_sql_idle_connections {idle}
# TYPE process_start_time_seconds gauge
process_start_time_seconds {started}
# TYPE promhttp_metric_handler_requests_in_flight gauge
promhttp_metric_handler_requests_in_flight {active}
# TYPE promhttp_metric_handler_requests_total counter
promhttp_metric_handler_requests_total{{code=\"200\"}} {success}
promhttp_metric_handler_requests_total{{code=\"500\"}} {failure}
promhttp_metric_handler_requests_total{{code=\"503\"}} {busy}
"
    );
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    process_metrics(&mut text).await;
    (
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        text,
    )
}
