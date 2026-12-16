//! One unambiguous representation for signed and unsigned protocol objects.
use crate::{Error, Result};
use axum::{
    Json,
    extract::{FromRequest, Request},
};
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::Value;
use std::fmt;

/// JSON maps must not contain duplicate keys. Two JOSE implementations
/// choosing different occurrences could disagree about issuer or audience.
struct Unique(Value);
impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Unique;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("JSON")
            }
            fn visit_bool<E: de::Error>(self, v: bool) -> std::result::Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_unit<E: de::Error>(self) -> std::result::Result<Unique, E> {
                Ok(Unique(Value::Null))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> std::result::Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> std::result::Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_f64<E: de::Error>(self, v: f64) -> std::result::Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Unique, A::Error> {
                let mut arr = Vec::new();
                while let Some(Unique(v)) = seq.next_element()? {
                    arr.push(v)
                }
                Ok(Unique(Value::Array(arr)))
            }
            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Unique, A::Error> {
                let mut obj = serde_json::Map::new();
                while let Some(k) = map.next_key::<String>()? {
                    if obj.contains_key(&k) {
                        return Err(de::Error::custom("duplicate member"));
                    }
                    obj.insert(k, map.next_value::<Unique>()?.0);
                }
                Ok(Unique(Value::Object(obj)))
            }
        }
        d.deserialize_any(V)
    }
}
/// Estimate decoded JSON storage for cache weights. Count backing
/// allocations as well as payload bytes for large arrays of small values.
pub fn json_weight(value: &Value) -> usize {
    let extra = match value {
        Value::String(s) => s.capacity(),
        Value::Array(a) => a.iter().map(json_weight).sum(),
        Value::Object(m) => m
            .iter()
            .map(|(key, v)| key.capacity() + std::mem::size_of::<String>() + json_weight(v))
            .sum(),
        _ => 0,
    };
    extra + std::mem::size_of::<Value>()
}

pub fn strict_json(bytes: &[u8]) -> Result<Value> {
    Ok(serde_json::from_slice::<Unique>(bytes)?.0)
}

/// Apply Axum's media type and body limits, then reject duplicate properties
/// at any level. Never include a field value in a parsing error.
pub struct JsonBody(pub Value);

impl<S: Send + Sync> FromRequest<S> for JsonBody {
    type Rejection = Error;
    async fn from_request(request: Request, state: &S) -> Result<Self> {
        let Json(Unique(value)) = Json::<Unique>::from_request(request, state)
            .await
            .map_err(|rejection| Error::new(rejection.status(), "invalid JSON request"))?;
        Ok(Self(value))
    }
}
