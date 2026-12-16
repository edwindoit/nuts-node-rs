use anyhow::{Result, bail};
use nuts_core::Config;
use opentelemetry::{global, trace::TracerProvider};
use opentelemetry_otlp::{SpanExporter, WithExportConfig, WithHttpConfig};
use opentelemetry_sdk::{
    Resource,
    propagation::TraceContextPropagator,
    runtime::Tokio,
    trace::{SdkTracerProvider, span_processor_with_async_runtime::BatchSpanProcessor},
};
use tracing_subscriber::{EnvFilter, layer::SubscriberExt, util::SubscriberInitExt};

pub fn start(cfg: &Config) -> Result<Option<SdkTracerProvider>> {
    let provider = if cfg.get("tracing.endpoint").is_empty() {
        None
    } else {
        let service = match cfg.get("tracing.servicename") {
            "" => "nuts-node",
            v => v,
        }
        .to_owned();
        let scheme = if cfg.flag("tracing.insecure") {
            "http"
        } else {
            "https"
        };
        let host = cfg.get("tracing.endpoint");
        if host.contains(['/', '@', '?', '#']) {
            bail!("tracing.endpoint must contain a host and optional port")
        }
        let endpoint = format!("{scheme}://{host}/v1/traces");
        let client = reqwest::Client::builder()
            .use_rustls_tls()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(5))
            .build()?;
        let exporter = SpanExporter::builder()
            .with_http()
            .with_http_client(client)
            .with_endpoint(endpoint)
            .build()?;
        let processor = BatchSpanProcessor::builder(exporter, Tokio).build();
        let provider = SdkTracerProvider::builder()
            .with_span_processor(processor)
            .with_resource(Resource::builder().with_service_name(service).build())
            .build();
        global::set_text_map_propagator(TraceContextPropagator::new());
        Some(provider)
    };
    let layer = provider
        .as_ref()
        .map(|p| tracing_opentelemetry::layer().with_tracer(p.tracer("nuts-node")));
    // Only application targets may log at debug/trace. HTTP and SQL libraries
    // can otherwise include complete request URIs and connection details.
    let requests = if provider.is_some() { "info" } else { "off" };
    let filter = EnvFilter::try_new(format!(
        "warn,nuts={},audit=info,nuts_http::request={requests},nuts_core::request={requests},nuts_sql={requests}",
        cfg.get("verbosity")
    ))?;
    let base = tracing_subscriber::registry().with(filter).with(layer);
    let fmt = tracing_subscriber::fmt::layer()
        .with_ansi(false)
        .with_writer(std::io::stderr);
    if cfg.get("loggerformat") == "json" {
        base.with(fmt.json()).try_init()?
    } else {
        base.with(fmt).try_init()?
    }
    Ok(provider)
}
