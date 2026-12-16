#![forbid(unsafe_code)]
mod client;
mod telemetry;
use anyhow::Result;
use nuts_core::{Command, Config, Outbound, SPEC_COMMIT, SPEC_VERSION};
use nuts_crypto::KeyStore;
use nuts_http::Routes;
use nuts_pki::Pki;
use nuts_storage::Store;
use std::{sync::Arc, time::Duration};
use tokio_util::sync::CancellationToken;

#[cfg(all(feature = "alloc-mimalloc", feature = "alloc-jemalloc"))]
compile_error!("choose one global allocator");

#[cfg(feature = "alloc-mimalloc")]
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[cfg(all(feature = "alloc-jemalloc", not(feature = "alloc-mimalloc")))]
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[tokio::main]
async fn main() -> Result<()> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let env = std::env::vars().filter(|(k, _)| k.starts_with("NUTS_"));
    let (cmd, cfg) = Config::load(std::env::args().skip(1), env).await?;
    match cmd {
        Command::Help => print!("{}", Config::help()),
        Command::Version => println!("nuts-node-rs {SPEC_VERSION} (upstream {SPEC_COMMIT})"),
        Command::Config => print!("{cfg}"),
        Command::Client(args) => client::run(&args, cfg).await?,
        Command::Server => {
            let telemetry = telemetry::start(&cfg)?;
            let result = serve(Arc::new(cfg)).await;
            if let Some(provider) = telemetry {
                tokio::task::spawn_blocking(move || provider.shutdown()).await??;
            }
            result?;
        }
    }
    Ok(())
}

async fn serve(config: Arc<Config>) -> Result<()> {
    let db = Store::open(&config).await?;
    let keys = KeyStore::open(&config, db.clone()).await?;
    let pki = Pki::from_config(&config).await?;
    let outbound = Outbound::with_tls(&config, Some(pki.tls(&config).await?)).await?;
    let vdr = nuts_vdr::Vdr::new(
        &config,
        db.clone(),
        keys.clone(),
        pki.clone(),
        outbound.clone(),
    )?;
    let vcr = nuts_vcr::Vcr::new(&config, db.clone(), vdr.clone(), outbound.clone()).await?;
    let discovery =
        nuts_discovery::Discovery::new(&config, db.clone(), vcr.clone(), outbound.clone()).await?;
    let iam = nuts_auth::Auth::new(
        &config,
        db.clone(),
        vcr.clone(),
        keys.clone(),
        outbound.clone(),
    )
    .await?;
    let routes = Routes::default()
        .merge(vdr.internal(), vdr.public())
        .merge(vcr.internal(), vcr.public())
        .merge(discovery.internal(), discovery.public())
        .merge(iam.internal(), iam.public())
        .assemble(config.clone(), db.clone(), keys, pki.clone())
        .await?;
    let stop = CancellationToken::new();
    let signal = tokio::spawn(shutdown(stop.clone()));
    let refresh = tokio::spawn(pki.maintain());
    let poll = tokio::spawn(discovery.maintain());
    let cleanup = tokio::spawn({
        let db = db.clone();
        async move {
            let mut tick = tokio::time::interval(Duration::from_secs(60));
            loop {
                tick.tick().await;
                if db.prune().await.is_err() {
                    tracing::warn!("failed to prune expired sessions")
                }
            }
        }
    });
    let outcome = routes.serve(&config, stop.clone()).await;
    stop.cancel();
    signal.abort();
    refresh.abort();
    poll.abort();
    cleanup.abort();
    db.close().await;
    Ok(outcome?)
}

async fn shutdown(stop: CancellationToken) {
    #[cfg(unix)]
    {
        if let Ok(mut term) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            tokio::select! {_=term.recv()=>(),_=tokio::signal::ctrl_c()=>()}
            stop.cancel();
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
    stop.cancel();
}
