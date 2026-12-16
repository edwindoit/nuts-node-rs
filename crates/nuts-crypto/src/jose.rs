use crate::{PrivateKey, PublicKey};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nuts_core::strict_json;
use nuts_core::{BODY_LIMIT, Error, Result, b64, field, now, unb64, values};
use serde_json::{Value, json};

pub fn check_times(claims: &Value, skew: i64, require_exp: bool) -> Result<()> {
    check_times_at(claims, now(), skew, require_exp)
}
/// Check signed NumericDate fields against the API's effective verification
/// time. Credential JWTs use the tag's zero-skew JOSE validation while
/// linked-data and proof protocols have their own skew allowances.
pub fn check_times_at(claims: &Value, n: i64, skew: i64, require_exp: bool) -> Result<()> {
    if !(0..=60).contains(&skew) {
        return Err(Error::invalid("invalid clock skew"));
    }
    for key in ["exp", "iat", "nbf"] {
        if let Some(t) = claims.get(key) {
            let time = t
                .as_i64()
                .ok_or_else(|| Error::invalid("invalid JWT time"))?;
            if (key == "exp" && time <= n.saturating_sub(skew))
                || (key != "exp" && time > n.saturating_add(skew))
            {
                return Err(Error::invalid("JWT outside validity period"));
            }
        } else if key == "exp" && require_exp {
            return Err(Error::invalid("missing exp"));
        }
    }
    if let Some(exp) = claims["exp"].as_i64()
        && ["iat", "nbf"]
            .iter()
            .any(|k| claims[k].as_i64().is_some_and(|t| t >= exp))
    {
        return Err(Error::invalid("invalid JWT validity interval"));
    }
    Ok(())
}
pub fn audience(claims: &Value, expected: &str) -> bool {
    let audiences = values(&claims["aud"]);
    !expected.is_empty()
        && audiences
            .iter()
            .all(|a| a.as_str().is_some_and(|value| !value.is_empty()))
        && audiences.iter().any(|a| a.as_str() == Some(expected))
}

fn validate_header(header: &Value, detached: bool) -> Result<Option<PublicKey>> {
    let alg = field(header, "alg")?;
    if header["alg"] == "none" || header.get("jku").is_some() || header.get("x5u").is_some() {
        return Err(Error::invalid("unsafe JOSE header"));
    }
    if header.get("crit").is_some() || header.get("b64").is_some() {
        let unencoded = header["b64"] == false && header["crit"] == json!(["b64"]) && detached;
        if !(unencoded || header["b64"] == true && header.get("crit").is_none()) {
            return Err(Error::invalid("unsupported critical header"));
        }
    }
    header
        .get("jwk")
        .map(|jwk| PublicKey::verification_jwk(jwk, Some(alg)))
        .transpose()
}

fn decode_json(encoded: &str) -> Result<Value> {
    if encoded.len() > 1364 {
        return strict_json(&unb64(encoded)?);
    }
    let mut buffer = [0; 1024];
    let len = URL_SAFE_NO_PAD
        .decode_slice(encoded, &mut buffer)
        .map_err(|_| Error::invalid("invalid base64url"))?;
    strict_json(&buffer[..len])
}

/// The signature covers the original encoded input, without reserialization.
pub struct Compact<'a> {
    header: Value,
    embedded: Option<PublicKey>,
    input: &'a str,
    encoded: &'a str,
    sig: &'a str,
}
impl<'a> Compact<'a> {
    pub fn parse(token: &'a str) -> Result<Self> {
        let malformed = || Error::invalid("malformed JWS");
        if token.len() > BODY_LIMIT {
            return Err(malformed());
        }
        let (input, sig) = token.rsplit_once('.').ok_or_else(malformed)?;
        let (h, encoded) = input.split_once('.').ok_or_else(malformed)?;
        if sig.is_empty() || sig.len() > 1400 || h.len() > 65536 || encoded.contains('.') {
            return Err(malformed());
        }
        let header = decode_json(h)?;
        let embedded = validate_header(&header, encoded.is_empty())?;
        Ok(Self {
            header,
            embedded,
            input,
            encoded,
            sig,
        })
    }
    /// Accept only the v6 protocol algorithms before resolving a remote key.
    /// The SSH token middleware has a separate algorithm set including RS512.
    pub fn parse_iam(token: &'a str) -> Result<Self> {
        let signed = Self::parse(token)?;
        if !crate::IAM_ALGORITHMS.contains(&signed.alg()?) {
            return Err(Error::invalid("unsupported v6 signature algorithm"));
        }
        Ok(signed)
    }
    /// Consume the parser to keep its protected fields alongside a verified
    /// credential. As with header(), this does not authenticate the input.
    pub fn into_header(self) -> Value {
        self.header
    }
    /// The immutable protected header is untrusted until signature verification.
    pub fn header(&self) -> &Value {
        &self.header
    }
    pub(crate) fn embedded_key(&self) -> Result<&PublicKey> {
        self.embedded
            .as_ref()
            .ok_or_else(|| Error::invalid("missing JWK"))
    }
    /// Excludes signature bytes so re-encoding a valid ECDSA signature cannot
    /// create a second replay identity for the same signed input.
    pub fn signing_input(&self) -> &'a str {
        self.input
    }
    pub fn kid(&self) -> Result<&str> {
        field(&self.header, "kid")
    }
    pub fn alg(&self) -> Result<&str> {
        field(&self.header, "alg")
    }
    fn verify_input(&self, key: &PublicKey, input: &[u8]) -> Result<()> {
        if self
            .embedded
            .as_ref()
            .is_some_and(|declared| declared != key)
        {
            return Err(Error::invalid("protected JWK mismatch"));
        }
        let mut signature = [0u8; 1024];
        let len = URL_SAFE_NO_PAD
            .decode_slice(self.sig, &mut signature)
            .map_err(|_| Error::invalid("invalid JWS signature"))?;
        key.verify(self.alg()?, input, &signature[..len])
    }
    fn verify_attached(&self, key: &PublicKey) -> Result<()> {
        if self.header["b64"] == false {
            return Err(Error::invalid("detached payload required"));
        }
        self.verify_input(key, self.input.as_bytes())
    }
    pub fn verify(&self, key: &PublicKey) -> Result<Vec<u8>> {
        self.verify_attached(key)?;
        unb64(self.encoded)
    }
    pub fn claims(&self, key: &PublicKey) -> Result<Value> {
        self.verify_attached(key)?;
        let value = decode_json(self.encoded)?;
        if !value.is_object() {
            return Err(Error::invalid("invalid claims"));
        }
        Ok(value)
    }
    pub fn verify_detached(&self, key: &PublicKey, payload: &[u8]) -> Result<()> {
        if !self.encoded.is_empty() {
            return Err(Error::invalid("expected detached JWS"));
        }
        let mut input = self.input.as_bytes().to_vec();
        append_payload(&mut input, payload, self.header["b64"] == false);
        self.verify_input(key, &input)
    }
}
fn append_payload(buf: &mut Vec<u8>, payload: &[u8], raw: bool) {
    if raw {
        buf.extend_from_slice(payload)
    } else {
        buf.extend_from_slice(b64(payload).as_bytes())
    }
}
impl PrivateKey {
    pub fn jwt(&self, kid: &str, claims: &Value) -> Result<String> {
        self.jws(
            json!({"typ":"JWT","kid":kid}),
            nuts_core::wire_json(claims)?.as_bytes(),
            false,
        )
    }
    pub fn jws(&self, mut header: Value, data: &[u8], detached: bool) -> Result<String> {
        if !header.is_object() {
            return Err(Error::invalid("expected JOSE header"));
        }
        header["alg"] = self.algorithm().name().into();
        if let Some(key) = validate_header(&header, detached)? {
            if key != self.public() {
                return Err(Error::invalid("header JWK mismatch"));
            }
            if let Some(map) = header.as_object_mut() {
                map.remove("kid");
            }
        }
        let h = b64(serde_json::to_vec(&header)?);
        let mut input = Vec::with_capacity(h.len() + data.len() * 4 / 3 + 5);
        input.extend_from_slice(h.as_bytes());
        input.push(b'.');
        append_payload(&mut input, data, header["b64"] == false);
        let sig = self.sign(&input)?;
        if detached {
            input.truncate(h.len() + 1)
        }
        input.push(b'.');
        input.extend_from_slice(b64(sig).as_bytes());
        String::from_utf8(input).map_err(|_| Error::internal())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::Algorithm;
    #[tokio::test]
    async fn all_algorithms_and_detached_payloads() {
        for alg in [
            Algorithm::Ed25519,
            Algorithm::P256,
            Algorithm::P384,
            Algorithm::Rsa,
        ] {
            let k = PrivateKey::generate(alg).await.unwrap();
            let key = PrivateKey::from_pem(&k.pem().unwrap()).unwrap();
            let public = PublicKey::from_jwk(&key.public().jwk()).unwrap();
            assert_eq!(public.thumbprint(), k.public().thumbprint());
            let token = k.jwt("a", &json!({"iss":"test"})).unwrap();
            let compact = Compact::parse(&token).unwrap();
            assert_eq!(compact.claims(&public).unwrap()["iss"], "test");
            let tampered = token.replace(compact.encoded, "e30");
            assert!(Compact::parse(&tampered).unwrap().verify(&public).is_err());
            for header in [json!({}), json!({"b64":false,"crit":["b64"]})] {
                let s = k.jws(header, b"binary\x00\xff", true).unwrap();
                let detached = Compact::parse(&s).unwrap();
                detached
                    .verify_detached(&public, b"binary\x00\xff")
                    .unwrap();
                assert!(detached.verify_detached(&public, b"other").is_err());
            }
        }
    }
    #[test]
    fn refuses_ambiguous_documents() {
        assert!(strict_json(br#"{"iss":"one","iss":"two"}"#).is_err());
        assert!(Compact::parse("eyJhbGciOiJub25lIn0.e30.YQ").is_err());
        assert!(check_times(&json!({"exp":1}), 0, true).is_err());
        assert!(check_times(&json!({"exp":"tomorrow"}), 5, true).is_err());
    }
}
