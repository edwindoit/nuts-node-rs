#![forbid(unsafe_code)]
//! Shared configuration, wire errors and guarded outbound HTTP.
mod cache;
mod config;
mod duration;
mod error;
mod json;
mod outbound;

pub use cache::Cacheable;
pub use config::{Command, Config};
pub use error::{Error, Result};
pub use json::{JsonBody, json_weight, strict_json, wire_json};
pub use outbound::{Outbound, Reply};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::{RngCore, rngs::OsRng};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

pub const SPEC_VERSION: &str = "v6.2.23";
pub const SPEC_COMMIT: &str = "9c3bc8e0a2ada88973399f3066d63590df229c6e";
pub const BODY_LIMIT: usize = 2 * 1024 * 1024;

pub fn now() -> i64 {
    chrono::Utc::now().timestamp()
}
pub fn timestamp(t: i64) -> Result<String> {
    chrono::DateTime::from_timestamp(t, 0)
        .map(|v| v.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
        .ok_or_else(|| Error::invalid("invalid timestamp"))
}
pub fn parse_time(s: &str) -> Result<i64> {
    chrono::DateTime::parse_from_rfc3339(s)
        .map(|t| t.timestamp())
        .map_err(|_| Error::invalid("invalid RFC3339 timestamp"))
}
pub fn b64(v: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(v)
}
pub fn unb64(v: &str) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(v)
        .map_err(|_| Error::invalid("invalid base64url"))
}
pub fn sha256(v: impl AsRef<[u8]>) -> [u8; 32] {
    Sha256::digest(v).into()
}
pub fn digest(v: impl AsRef<[u8]>) -> String {
    b64(sha256(v))
}
pub fn random_token() -> String {
    let mut bytes = [0; 32];
    OsRng.fill_bytes(&mut bytes);
    b64(bytes)
}
pub fn secret_eq(a: &str, b: &str) -> bool {
    bool::from(Sha256::digest(a).ct_eq(&Sha256::digest(b)))
}
/// Parse a required, nonempty string without reflecting its contents in errors.
pub fn field<'a>(obj: &'a serde_json::Value, key: &str) -> Result<&'a str> {
    obj.get(key)
        .and_then(|v| v.as_str())
        .filter(|v| !v.is_empty())
        .ok_or_else(|| Error::invalid(format!("missing or invalid {key}")))
}
pub fn values(v: &serde_json::Value) -> &[serde_json::Value] {
    match v {
        serde_json::Value::Null => &[],
        serde_json::Value::Array(a) => a,
        _ => std::slice::from_ref(v),
    }
}
