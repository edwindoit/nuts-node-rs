//! One unambiguous representation for signed and unsigned protocol objects.
use crate::{Error, Result};
use axum::{
    Json,
    extract::{FromRequest, Request},
};
use serde::de::{self, Deserialize, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::Value;
use std::fmt;

/// JSON maps must not contain duplicate keys. Two JOSE implementations
/// choosing different occurrences could disagree about issuer or audience.
struct Unique(Value);
const MAX_NODES: usize = 65_536;
const MAX_DEPTH: usize = 64;

/// A byte limit alone allows a tiny JSON array to allocate millions of
/// values. Charge each value while deserializing, before allocating it.
struct ReadValue<'a> {
    remaining: &'a mut usize,
    depth: usize,
}
impl ReadValue<'_> {
    fn child(&mut self) -> ReadValue<'_> {
        ReadValue {
            remaining: self.remaining,
            depth: self.depth + 1,
        }
    }
}
impl<'de> DeserializeSeed<'de> for ReadValue<'_> {
    type Value = Value;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> std::result::Result<Value, D::Error> {
        if self.depth > MAX_DEPTH || *self.remaining == 0 {
            return Err(de::Error::custom("JSON complexity limit"));
        }
        *self.remaining -= 1;
        d.deserialize_any(self)
    }
}
impl<'de> Visitor<'de> for ReadValue<'_> {
    type Value = Value;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JSON")
    }
    fn visit_bool<E: de::Error>(self, v: bool) -> std::result::Result<Value, E> {
        Ok(v.into())
    }
    fn visit_unit<E: de::Error>(self) -> std::result::Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Value, E> {
        Ok(v.into())
    }
    fn visit_string<E: de::Error>(self, v: String) -> std::result::Result<Value, E> {
        Ok(v.into())
    }
    fn visit_i64<E: de::Error>(self, v: i64) -> std::result::Result<Value, E> {
        Ok(v.into())
    }
    fn visit_u64<E: de::Error>(self, v: u64) -> std::result::Result<Value, E> {
        Ok(v.into())
    }
    fn visit_f64<E: de::Error>(self, v: f64) -> std::result::Result<Value, E> {
        Ok(v.into())
    }
    fn visit_seq<A: SeqAccess<'de>>(mut self, mut seq: A) -> std::result::Result<Value, A::Error> {
        let mut items = Vec::new();
        while let Some(value) = seq.next_element_seed(self.child())? {
            items.push(value);
        }
        Ok(Value::Array(items))
    }
    fn visit_map<A: MapAccess<'de>>(mut self, mut map: A) -> std::result::Result<Value, A::Error> {
        let mut object = serde_json::Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if object.contains_key(&key) {
                return Err(de::Error::custom("duplicate member"));
            }
            let value = map.next_value_seed(self.child())?;
            object.insert(key, value);
        }
        Ok(Value::Object(object))
    }
}
impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let mut remaining = MAX_NODES;
        ReadValue {
            remaining: &mut remaining,
            depth: 0,
        }
        .deserialize(d)
        .map(Unique)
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

/// Encode an already decoded value. Keep the interface narrow: raw JSON,
/// protocol input, duplicate checks and float parsing stay with serde_json.
pub fn wire_json(value: &Value) -> Result<String> {
    #[cfg(feature = "simd-json")]
    {
        sonic_rs::to_string(value).map_err(|_| Error::internal())
    }
    #[cfg(not(feature = "simd-json"))]
    {
        Ok(serde_json::to_string(value)?)
    }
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
        if !value.is_object() {
            return Err(Error::invalid("expected JSON object"));
        }
        Ok(Self(value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn wire_encoding_matches_serde_for_protocol_values() {
        let controls = (0..=127).map(char::from).collect::<String>();
        let value = serde_json::json!({
            "string": [controls, "𐀀☃東京", "x".repeat(8192)],
            "number": [i64::MIN, u64::MAX, -0.0, f64::MIN_POSITIVE, f64::MAX],
            "nested": [true, false, null, {"$serde_json::private::RawValue":"[]" }],
        });
        assert_eq!(wire_json(&value).unwrap(), value.to_string());
        let negative_zero = strict_json(b"-0").unwrap();
        assert!(negative_zero.as_f64().unwrap().is_sign_negative());
        assert_eq!(wire_json(&negative_zero).unwrap(), "-0.0");
        // Sweep exponents and mantissas without random test inputs.
        let mut bits = 1u64;
        for _ in 0..8192 {
            bits = bits.wrapping_mul(6364136223846793005).wrapping_add(1);
            let n = f64::from_bits(bits);
            if n.is_finite() {
                let value = Value::from(n);
                let encoded = wire_json(&value).unwrap();
                assert_eq!(encoded, value.to_string());
                assert_eq!(strict_json(encoded.as_bytes()).unwrap(), value);
            }
        }
    }

    #[test]
    fn rejects_duplicates_and_bounds_nested_input() {
        let nested = |n| format!("{}0{}", "[".repeat(n), "]".repeat(n));
        assert!(strict_json(nested(MAX_DEPTH).as_bytes()).is_ok());
        assert!(strict_json(nested(MAX_DEPTH + 1).as_bytes()).is_err());
        assert!(strict_json(br#"{"a":[{"key":1,"ke\u0079":2}]}"#).is_err());
        assert!(strict_json(b"{} {}").is_err());
        let seq = |n| format!("[{}0]", "0,".repeat(n));
        assert!(strict_json(seq(MAX_NODES - 2).as_bytes()).is_ok());
        assert!(strict_json(seq(MAX_NODES - 1).as_bytes()).is_err());
    }
}
