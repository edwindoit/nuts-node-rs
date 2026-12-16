use anyhow::{Result, anyhow, bail};
use nuts_core::{BODY_LIMIT, Config, strict_json};
use reqwest::{Method, Url};
use serde_json::{Value, json};
use std::path::PathBuf;
use zeroize::Zeroizing;

async fn credential(config: &Config) -> Result<Zeroizing<String>> {
    if !config.get("token").is_empty() {
        return Ok(Zeroizing::new(config.get("token").to_string()));
    }
    let path = config.get("token-file");
    let file = if path.is_empty() {
        let Some(home) = std::env::var_os("HOME") else {
            return Ok(Zeroizing::default());
        };
        PathBuf::from(home).join(".nuts-client.cfg")
    } else {
        PathBuf::from(path)
    };
    match tokio::fs::read_to_string(file).await {
        Ok(s) => Ok(Zeroizing::new(s)),
        Err(e) if path.is_empty() && e.kind() == std::io::ErrorKind::NotFound => {
            Ok(Zeroizing::default())
        }
        Err(e) => Err(e.into()),
    }
}
fn one_or_many(s: &str) -> Value {
    if s.contains(',') {
        json!(s.split(',').collect::<Vec<_>>())
    } else {
        json!(s)
    }
}
pub async fn run(args: &[String], cfg: Config) -> Result<()> {
    let addr = cfg.get("address");
    let mut url = if addr.contains("://") {
        Url::parse(addr)?
    } else {
        Url::parse(&format!("http://{addr}"))?
    };
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || !matches!(url.scheme(), "http" | "https")
    {
        bail!("invalid node address")
    }
    let parts = args.iter().map(String::as_str).collect::<Vec<_>>();
    let mut method = Method::GET;
    let mut body = None;
    let path = match parts.as_slice() {
        ["status"] => vec!["status", "diagnostics"],
        ["vdr", "create-did"] | ["vdr", "create-did", _] => {
            if !cfg.flag("v2") {
                bail!("only --v2 web subject creation is supported")
            }
            method = Method::POST;
            body = Some(match parts.get(2) {
                Some(name) => json!({"subject":name}),
                None => json!({}),
            });
            vec!["internal", "vdr", "v2", "subject"]
        }
        ["vdr", "resolve", did] => vec!["internal", "vdr", "v2", "did", did],
        ["vcr", op @ ("trust" | "untrust"), kind, issuer] => {
            method = if *op == "trust" {
                Method::POST
            } else {
                Method::DELETE
            };
            body = Some(json!({"issuer":issuer,"credentialType":kind}));
            vec!["internal", "vcr", "v2", "verifier", "trust"]
        }
        ["vcr", op @ ("list-trusted" | "list-untrusted"), kind] => vec![
            "internal",
            "vcr",
            "v2",
            "verifier",
            kind,
            op.trim_start_matches("list-"),
        ],
        ["vcr", "issue", context, kind, issuer, subject] => {
            method = Method::POST;
            if cfg.flag("publish") || cfg.get("visibility") != "private" {
                bail!("web credentials cannot be published to the legacy network")
            }
            let subject = strict_json(subject.as_bytes())?;
            if !subject.is_object() {
                bail!("credential subject must be a JSON object")
            }
            let mut req =
                json!({"type":one_or_many(kind),"issuer":issuer,"credentialSubject":subject});
            if !context.is_empty() {
                req["@context"] = one_or_many(context);
            }
            if !cfg.get("expiration").is_empty() {
                req["expirationDate"] = cfg.get("expiration").into();
            }
            if cfg.get("expiration").is_empty() {
                req["withStatusList2021Revocation"] = true.into();
            }
            body = Some(req);
            vec!["internal", "vcr", "v2", "issuer", "vc"]
        }
        _ => bail!("unsupported command or arguments"),
    };
    url.path_segments_mut()
        .map_err(|_| anyhow!("invalid node address"))?
        .pop_if_empty()
        .extend(path);
    let token = credential(&cfg).await?;
    let client = reqwest::Client::builder()
        .use_rustls_tls()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .timeout(cfg.duration("timeout")?)
        .build()?;
    let mut req = client.request(method, url);
    if let Some(body) = body {
        req = req.json(&body)
    }
    if !token.trim().is_empty() {
        req = req.bearer_auth(token.trim())
    }
    let mut res = req
        .send()
        .await
        .map_err(|_| anyhow!("node request failed"))?;
    if !res.status().is_success() {
        bail!("node returned HTTP {}", res.status())
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = res.chunk().await? {
        if bytes.len() + chunk.len() > BODY_LIMIT {
            bail!("response too large")
        }
        bytes.extend_from_slice(&chunk);
    }
    display(&parts, &cfg, &bytes)
}

fn display(parts: &[&str], cfg: &Config, bytes: &[u8]) -> Result<()> {
    let print_json = |v: &Value| -> Result<()> {
        println!("{}", serde_json::to_string_pretty(v)?);
        Ok(())
    };
    match parts {
        ["vdr", "create-did", ..] => {
            let out = strict_json(bytes)?;
            if !out["documents"].is_array() {
                bail!("invalid subject response")
            }
            print_json(&out["documents"])?;
        }
        ["vdr", "resolve", _] => {
            let out = strict_json(bytes)?;
            let doc = cfg.flag("document");
            let metadata = cfg.flag("metadata");
            if doc || !metadata {
                print_json(&out["document"])?;
            }
            if metadata || !doc {
                print_json(&out["documentMetadata"])?;
            }
        }
        ["vcr", op @ ("trust" | "untrust"), kind, issuer] => {
            let verb = if *op == "trust" { "now" } else { "no longer" };
            println!("{issuer} is {verb} trusted as issuer of {kind}");
        }
        ["vcr", "list-trusted" | "list-untrusted", _] => {
            let issuers: Vec<String> = serde_json::from_slice(bytes)?;
            println!("{}", issuers.join("\n"));
        }
        ["vcr", "issue", ..] => print_json(&strict_json(bytes)?)?,
        _ if !bytes.is_empty() => println!("{}", std::str::from_utf8(bytes)?.trim_end()),
        _ => {}
    }
    Ok(())
}
