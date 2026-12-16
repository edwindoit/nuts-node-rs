#![forbid(unsafe_code)]
//! Native credential issuance, holder wallets, revocation and presentation exchange.
mod api;
mod credential;
pub mod ld;
pub mod openid4vci;
pub mod pe;
mod presentation;
mod registry;
mod repository;
mod status;

pub use credential::Credential;
use nuts_core::{Config, Error, Outbound, Result, field, values};
use nuts_storage::Store;
use nuts_vdr::Vdr;
pub use presentation::Presentation;
use serde_json::{Value, json};
use std::sync::Arc;
use uuid::Uuid;

#[derive(Clone)]
pub struct Vcr {
    db: Store,
    pub vdr: Vdr,
    http: Outbound,
    pub contexts: ld::Contexts,
    base: Arc<str>,
    issuance: Arc<openid4vci::Issuance>,
    lists: moka::future::Cache<String, Arc<status::List>>,
}

impl Vcr {
    pub async fn new(config: &Config, db: Store, vdr: Vdr, http: Outbound) -> Result<Self> {
        let contexts = ld::Contexts::load(config, http.clone()).await?;
        let vcr = Self {
            issuance: Arc::new(openid4vci::Issuance::load(config, &vdr, &http).await?),
            db,
            vdr,
            http,
            contexts,
            base: config.url().trim_end_matches('/').into(),
            lists: moka::future::Cache::builder()
                .max_capacity(512)
                .time_to_live(std::time::Duration::from_secs(60))
                .build(),
        };
        vcr.index_registry().await?;
        Ok(vcr)
    }
}
fn id(did: &str) -> String {
    format!("{did}#{}", Uuid::new_v4())
}
fn strings(value: &Value) -> Result<Vec<Value>> {
    let vals = values(value);
    if vals.len() > 16
        || vals
            .iter()
            .any(|v| v.as_str().is_none_or(|s| s.is_empty() || s.len() > 2048))
    {
        return Err(Error::invalid("invalid context or type"));
    }
    Ok(vals.to_vec())
}
fn has(doc: &Value, name: &str, needle: &str) -> bool {
    values(&doc[name]).iter().any(|v| v == needle)
}
fn singleton(mut list: Vec<Value>) -> Value {
    if list.len() == 1 {
        list.remove(0)
    } else {
        Value::Array(list)
    }
}
fn time_field(doc: &Value, k: &str) -> Result<Option<i64>> {
    doc.get(k)
        .map(|_| nuts_core::parse_time(field(doc, k)?))
        .transpose()
}
fn number(claims: &Value, key: &str) -> Result<Option<i64>> {
    claims
        .get(key)
        .map(|v| {
            v.as_i64()
                .ok_or_else(|| Error::invalid("invalid numeric date"))
        })
        .transpose()
}
fn lifetime(created: i64, expires: Option<i64>, at: i64) -> Result<()> {
    if created > at.saturating_add(5)
        || expires.is_some_and(|e| e <= created || e <= at.saturating_sub(5))
    {
        return Err(Error::invalid(
            "credential or proof is not valid at this time",
        ));
    }
    Ok(())
}
fn proof(doc: &Value) -> Result<&Value> {
    match values(&doc["proof"]) {
        [p] => Ok(p),
        _ => Err(Error::invalid("expected a single proof")),
    }
}
pub fn parse_raw(raw: &str) -> Result<Value> {
    if raw.starts_with('{') || raw.starts_with('"') {
        nuts_crypto::strict_json(raw.as_bytes())
    } else {
        Ok(json!(raw))
    }
}
pub fn raw_string(value: &Value) -> Result<String> {
    value
        .as_str()
        .map(|s| Ok(s.to_owned()))
        .unwrap_or_else(|| Ok(serde_json::to_string(value)?))
}
