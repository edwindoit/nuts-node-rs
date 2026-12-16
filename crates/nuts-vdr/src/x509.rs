use crate::{DID_CONTEXT, add_key, verification_method};
use nuts_core::{Error, Result, b64, secret_eq};
use nuts_pki::{Pki, parse, x5c};
use percent_encoding::percent_decode_str;
use serde_json::{Value, json};
use sha2::{Digest, Sha256, Sha384, Sha512};
use x509_parser::{
    asn1_rs::{Any, Class, FromDer},
    prelude::{GeneralName, X509Certificate},
};

fn invalid() -> Error {
    Error::invalid("invalid did:x509 policy or chain")
}
pub async fn document(did: &str, reference: &str, header: &Value, pki: &Pki) -> Result<Value> {
    let mut parts = reference.split("::");
    let mut id = parts.next().ok_or_else(invalid)?.split(':');
    let (Some("0"), Some(hash), Some(expected), None) =
        (id.next(), id.next(), id.next(), id.next())
    else {
        return Err(invalid());
    };
    let chain = x5c(header)?;
    let alg = hash.to_ascii_lowercase();
    let mut pinned = None;
    for (i, der) in chain.iter().enumerate().skip(1) {
        let fp = match alg.as_str() {
            "sha256" => b64(Sha256::digest(der)),
            "sha384" => b64(Sha384::digest(der)),
            "sha512" => b64(Sha512::digest(der)),
            _ => return Err(Error::invalid("unsupported did:x509 fingerprint algorithm")),
        };
        if secret_eq(expected, &fp) {
            pinned = Some(i);
            break;
        }
    }
    let public = pki
        .verify_pinned_chain(&chain, pinned.ok_or_else(invalid)?)
        .await?;
    let leaf = parse(&chain[0])?;
    for clause in parts {
        let mut words = clause.split(':');
        let group = words.next().ok_or_else(invalid)?;
        let mut found = false;
        while let Some(key) = words.next() {
            let encoded = words.next().filter(|v| !v.is_empty()).ok_or_else(invalid)?;
            let val = percent_decode_str(encoded)
                .decode_utf8()
                .map_err(|_| invalid())?;
            if !matches(&leaf, group, key, &val) {
                return Err(invalid());
            }
            found = true;
        }
        if !found {
            return Err(invalid());
        }
    }
    let mut rel = Vec::new();
    let usage = leaf.key_usage().map_err(|_| invalid())?;
    if usage.as_ref().is_none_or(|v| v.value.digital_signature()) {
        rel.push("assertionMethod")
    }
    if usage.as_ref().is_none_or(|v| v.value.key_agreement()) {
        rel.push("keyAgreement")
    }
    if rel.is_empty() {
        return Err(invalid());
    }
    let mut doc = json!({"id":did,"controller":[did],"@context":[DID_CONTEXT]});
    add_key(&mut doc, verification_method(did, "0", &public), &rel)?;
    Ok(doc)
}
fn matches(leaf: &X509Certificate<'_>, group: &str, key: &str, val: &str) -> bool {
    match group {
        "subject" => {
            let oid = match key {
                "serialNumber" => "2.5.4.5",
                "CN" => "2.5.4.3",
                "L" => "2.5.4.7",
                "C" => "2.5.4.6",
                "O" => "2.5.4.10",
                "OU" => "2.5.4.11",
                "ST" => "2.5.4.8",
                "STREET" => "2.5.4.9",
                _ => return false,
            };
            leaf.subject()
                .iter_attributes()
                .any(|a| a.attr_type().to_id_string() == oid && a.as_str().ok() == Some(val))
        }
        "san" => {
            let Ok(Some(ext)) = leaf.subject_alternative_name() else {
                return false;
            };
            ext.value.general_names.iter().any(|n| match (n, key) {
                (GeneralName::DNSName(v), "dns") | (GeneralName::RFC822Name(v), "email") => {
                    *v == val
                }
                (GeneralName::IPAddress(v), "ip") => match val.parse::<std::net::IpAddr>() {
                    Ok(std::net::IpAddr::V4(ip)) => ip.octets() == *v,
                    Ok(std::net::IpAddr::V6(ip)) => ip.octets() == *v,
                    Err(_) => false,
                },
                (GeneralName::OtherName(oid, bytes), "otherName")
                    if oid.to_id_string() == "2.5.5.5" =>
                {
                    let Ok(([], outer)) = Any::from_der(bytes) else {
                        return false;
                    };
                    let Ok(([], inner)) = Any::from_der(outer.data) else {
                        return false;
                    };
                    outer.class() == Class::ContextSpecific
                        && outer.tag().0 == 0
                        && inner.class() == Class::Universal
                        && matches!(inner.tag().0, 12 | 19 | 22)
                        && inner.data == val.as_bytes()
                }
                _ => false,
            })
        }
        _ => false,
    }
}
/// Check the claim subset and validity interval after JOSE chain and
/// signature validation by the DID resolver.
pub fn validate_x509_assertions(
    issuer: &str,
    subject: &Value,
    header: &Value,
    issued: i64,
    expires: Option<i64>,
) -> Result<()> {
    let policy = issuer.strip_prefix("did:x509:").ok_or_else(invalid)?;
    let certs = x5c(header)?;
    let leaf = parse(certs.first().ok_or_else(invalid)?)?;
    let validity = leaf.validity();
    if issued < validity.not_before.timestamp()
        || expires.is_none_or(|t| t > validity.not_after.timestamp())
    {
        return Err(invalid());
    }
    let mut clauses = std::collections::BTreeMap::new();
    for clause in policy.split("::").skip(1) {
        let mut words = clause.split(':');
        let group = words.next().ok_or_else(invalid)?;
        // The resolver checked all clauses against the certificate. For
        // claim lookup vcr/credential/validator.go uses the final group of
        // each name. Earlier groups do not authorize additional claims.
        let mut group_values = std::collections::BTreeMap::new();
        while let Some(k) = words.next() {
            let encoded = words.next().ok_or_else(invalid)?;
            let val = percent_decode_str(encoded)
                .decode_utf8()
                .map_err(|_| invalid())?;
            if group_values.insert(k, val).is_some() {
                return Err(invalid());
            }
        }
        clauses.insert(group, group_values);
    }
    for (group, assertions) in subject.as_object().ok_or_else(invalid)? {
        if group == "id" {
            continue;
        }
        let policy = clauses.get(group.as_str()).ok_or_else(invalid)?;
        for (k, v) in assertions.as_object().ok_or_else(invalid)? {
            if policy.get(k.as_str()).is_none_or(|s| v != s.as_ref()) {
                return Err(invalid());
            }
        }
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::STANDARD};
    use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair};
    #[tokio::test]
    async fn fingerprint_and_identity_are_both_required() {
        let mut ca = CertificateParams::default();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca.distinguished_name.push(DnType::CommonName, "Test CA");
        let root = CertifiedIssuer::self_signed(ca, KeyPair::generate().unwrap()).unwrap();
        let mut req = CertificateParams::new(vec!["node.test".into()]).unwrap();
        req.distinguished_name.push(DnType::OrganizationName, "A B");
        let leaf = req.signed_by(&KeyPair::generate().unwrap(), &root).unwrap();
        let fp = nuts_core::digest(root.as_ref().der());
        let signed =
            json!({"x5c":[STANDARD.encode(leaf.der()),STANDARD.encode(root.as_ref().der())]});
        let pki = Pki::from_config(&nuts_core::Config::default())
            .await
            .unwrap();
        let reference = format!("0:sha256:{fp}::subject:O:A%20B::san:dns:node.test");
        let resolve = async |id: &str| document(&format!("did:x509:{id}"), id, &signed, &pki).await;
        assert!(resolve(&reference).await.is_ok());
        let mut pinned = signed.clone();
        pinned["x5t#S256"] = nuts_core::digest(leaf.der()).into();
        assert!(x5c(&pinned).is_ok());
        pinned["x5t#S256"] = fp.clone().into();
        assert!(x5c(&pinned).is_err());
        assert!(
            resolve(&reference.replace("node.test", "wrong.test"))
                .await
                .is_err()
        );
        assert!(
            resolve(&reference.replace(&fp, &nuts_core::digest(leaf.der())))
                .await
                .is_err()
        );
        assert!(
            resolve(&reference.replace("subject", "unknown"))
                .await
                .is_err()
        );
    }
}
