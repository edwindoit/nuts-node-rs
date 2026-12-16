use crate::{DID_CONTEXT, JWS_CONTEXT, RELATIONS, add_key, verification_method};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD},
};
use nuts_core::{Error, Result};
use nuts_crypto::{PublicKey, strict_json};
use percent_encoding::{AsciiSet, CONTROLS, percent_decode_str, utf8_percent_encode};
use serde_json::{Value, json};
use url::Url;

const ENCODE: &AsciiSet = &CONTROLS
    .add(b'~')
    .add(b'!')
    .add(b'$')
    .add(b'&')
    .add(b'\'')
    .add(b'(')
    .add(b')')
    .add(b'*')
    .add(b'+')
    .add(b',')
    .add(b';')
    .add(b'=')
    .add(b':')
    .add(b'@');
fn invalid() -> Error {
    Error::invalid("invalid did:web")
}
pub fn did_web(input: &str) -> Result<String> {
    let u = Url::parse(input)?;
    if !matches!(u.scheme(), "https" | "http")
        || u.query().is_some()
        || u.fragment().is_some()
        || !u.username().is_empty()
        || u.password().is_some()
    {
        return Err(invalid());
    }
    let path = u
        .path()
        .strip_suffix("/.well-known/did.json")
        .or_else(|| u.path().strip_suffix("/did.json"))
        .unwrap_or(u.path());
    let mut did = format!("did:web:{}", utf8_percent_encode(u.authority(), ENCODE));
    for element in path.split('/').filter(|s| !s.is_empty()) {
        did.push(':');
        did.push_str(&utf8_percent_encode(element, ENCODE).to_string());
    }
    Ok(did)
}
fn decode(s: &str) -> Result<std::borrow::Cow<'_, str>> {
    if s.is_empty()
        || s.match_indices('%').any(|(i, _)| {
            !s.as_bytes()
                .get(i + 1..i + 3)
                .is_some_and(|pair| pair.iter().all(u8::is_ascii_hexdigit))
        })
    {
        return Err(invalid());
    }
    let value = percent_decode_str(s).decode_utf8().map_err(|_| invalid())?;
    if matches!(value.as_ref(), "." | "..")
        || value.contains(['/', '\\', '#', '?', '%'])
        || value.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(invalid());
    }
    Ok(value)
}
pub fn web_url(did: &str) -> Result<Url> {
    let mut parts = did.strip_prefix("did:web:").ok_or_else(invalid)?.split(':');
    let authority = decode(parts.next().ok_or_else(invalid)?)?;
    if authority.contains('@') || authority.ends_with(':') {
        return Err(invalid());
    }
    let mut url = Url::parse(&format!("https://{authority}"))?;
    if url.domain().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
    {
        return Err(invalid());
    }
    for path in parts {
        let part = decode(path)?;
        url.path_segments_mut().map_err(|_| invalid())?.push(&part);
    }
    Ok(url)
}
pub fn jwk(did: &str, id: &str) -> Result<Value> {
    let raw = STANDARD_NO_PAD
        .decode(id)
        .or_else(|_| URL_SAFE_NO_PAD.decode(id))
        .map_err(|_| Error::invalid("invalid JWK encoding"))?;
    let jwk = strict_json(&raw)?;
    let key = PublicKey::from_jwk(&jwk)?;
    let mut method = verification_method(did, "0", &key);
    for constraint in ["alg", "use", "key_ops"] {
        if let Some(value) = jwk.get(constraint) {
            method["publicKeyJwk"][constraint] = value.clone();
        }
    }
    let mut doc = json!({"id":did,"@context":null});
    add_key(&mut doc, method, &["assertionMethod"])?;
    Ok(doc)
}
pub fn key(did: &str, id: &str) -> Result<Value> {
    let bad = || Error::invalid("invalid did:key");
    let raw = id
        .strip_prefix('z')
        .filter(|s| s.len() <= 1500)
        .ok_or_else(bad)?;
    let bytes = bs58::decode(raw).into_vec().map_err(|_| bad())?;
    let (prefix, data) = bytes.split_at_checked(2).ok_or_else(bad)?;
    // Fixed canonical unsigned varints for the multicodecs in vdr/didkey.
    let key = match prefix {
        [0xed, 0x01] => PublicKey::ed(data)?,
        [0xec, 0x01] => PublicKey::X25519(data.try_into().map_err(|_| bad())?),
        [0x80, 0x24] if data.len() == 33 => PublicKey::ec("P-256", data)?,
        [0x81, 0x24] if data.len() == 49 => PublicKey::ec("P-384", data)?,
        [0x82, 0x24] if data.len() == 67 => PublicKey::ec("P-521", data)?,
        [0x85, 0x24] => match PublicKey::from_spki(data)? {
            key @ PublicKey::Rsa { .. } => key,
            _ => return Err(bad()),
        },
        _ => return Err(bad()),
    };
    let mut doc = json!({"id":did,"@context":[JWS_CONTEXT,DID_CONTEXT]});
    let mut rel = RELATIONS.to_vec();
    rel.push("keyAgreement");
    add_key(&mut doc, verification_method(did, id, &key), &rel)?;
    Ok(doc)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn web_encoding_and_traversal() {
        for u in [
            "https://node.nl:8080/a+b/c",
            "https://node.nl/iam/staff",
            "https://node.nl/",
        ] {
            assert_eq!(web_url(&did_web(u).unwrap()).unwrap().as_str(), u)
        }
        for d in [
            "did:web:127.0.0.1",
            "did:web:127.1",
            "did:web:node.nl%40localhost",
            "did:web:node.nl::x",
            "did:web:node.nl:%2e%2e",
            "did:web:node.nl:%2F",
            "did:web:node.nl%2Ffoo",
            "did:web:node.nl:%",
            "did:web:node.nl:%252e",
        ] {
            assert!(web_url(d).is_err(), "{d}")
        }
    }
    #[test]
    fn upstream_multicodecs() {
        for (encoded, curve) in [
            (
                "z6MkiTBz1ymuepAQ4HEHYSF1H8quG5GLVVQR3djdX3mDooWp",
                "Ed25519",
            ),
            ("z6LSeu9HkTHSfLLeUs2nnzUSNedgDUevfNQgQjQC23ZCit6F", "X25519"),
            ("zDnaeucDGfhXHoJVqot3p21RuupNJ2fZrs8Lb1GV83VnSo2jR", "P-256"),
            (
                "z82Lm1MpAkeJcix9K8TMiLd5NMAhnwkjjCBeWHXyu3U4oT2MVJJKXkcVBgjGhnLBn2Kaau9",
                "P-384",
            ),
            (
                "z2J9gaYxrKVpdoG9A4gRnmpnRCcxU6agDtFVVBVdn1JedouoZN7SzcyREXXzWgt3gGiwpoHq7K68X4m32D8HgzG8wv3sY5j7",
                "P-521",
            ),
        ] {
            let doc = key(&format!("did:key:{encoded}"), encoded).unwrap();
            assert_eq!(doc["verificationMethod"][0]["publicKeyJwk"]["crv"], curve)
        }
    }
}
