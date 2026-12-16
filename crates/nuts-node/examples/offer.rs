#![forbid(unsafe_code)]
//! Explicit web-only OpenID4VCI initiation. Run alongside the serving
//! issuer, using the same data directory and server configuration.
use anyhow::{Result, bail};
use nuts_core::{Command, Config, Outbound};
use nuts_crypto::KeyStore;
use nuts_pki::Pki;
use nuts_storage::Store;
use nuts_vcr::Vcr;
use nuts_vdr::Vdr;

#[tokio::main]
async fn main() -> Result<()> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let mut args = std::env::args().skip(1);
    let Some(mode) = args.next() else {
        bail!("expected send or json")
    };
    let Some(id) = args.next() else {
        bail!("expected issued credential ID")
    };
    let args = std::iter::once("server".into()).chain(args);
    let env = std::env::vars().filter(|(k, _)| k.starts_with("NUTS_"));
    let (cmd, cfg) = Config::load(args, env).await?;
    if cmd != Command::Server {
        bail!("expected server configuration")
    }
    let db = Store::open(&cfg).await?;
    let keys = KeyStore::open(&cfg, db.clone()).await?;
    let pki = Pki::from_config(&cfg).await?;
    let http = Outbound::with_tls(&cfg, Some(pki.tls(&cfg).await?)).await?;
    let vdr = Vdr::new(&cfg, db.clone(), keys, pki, http.clone())?;
    let vcr = Vcr::new(&cfg, db.clone(), vdr, http).await?;
    match mode.as_str() {
        "send" => vcr.offer_credential(&id).await?,
        "json" => println!("{}", vcr.create_offer(&id).await?),
        _ => bail!("expected send or json"),
    }
    db.pool().close().await;
    Ok(())
}
