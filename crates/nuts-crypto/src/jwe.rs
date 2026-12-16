//! Compact JWE modes selected by crypto/jwx/algorithm.go at v6.2.23.
use crate::{PrivateKey, PublicKey, strict_json};
use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use aes_kw::KekAes256;
use aws_lc_rs::rsa::{self, OAEP_SHA256_MGF1SHA256};
use nuts_core::{Error, Result, b64, field, unb64};
use rand::{RngCore, rngs::OsRng};
use serde_json::Value;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;
const ECDH: &str = "ECDH-ES+A256KW";
const RSA: &str = "RSA-OAEP-256";

fn invalid() -> Error {
    Error::invalid("invalid encrypted message")
}
fn kdf(shared: &[u8], header: &Value) -> Result<KekAes256> {
    // One SHA-256 round of the Concat KDF produces the 256-bit KEK.
    let mut hash = Sha256::new();
    hash.update(1u32.to_be_bytes());
    hash.update(shared);
    hash.update((ECDH.len() as u32).to_be_bytes());
    hash.update(ECDH.as_bytes());
    for name in ["apu", "apv"] {
        let party = match header.get(name) {
            None => Vec::new(),
            Some(v) => unb64(v.as_str().ok_or_else(invalid)?)?,
        };
        hash.update((party.len() as u32).to_be_bytes());
        hash.update(party);
    }
    hash.update(256u32.to_be_bytes());
    let key = Zeroizing::new(<[u8; 32]>::from(hash.finalize()));
    KekAes256::try_from(key.as_slice()).map_err(|_| invalid())
}
fn check_headers(header: &Value) -> Result<()> {
    if !header.is_object()
        || ["zip", "crit", "jku", "x5u", "jwk"]
            .iter()
            .any(|k| header.get(k).is_some())
        || header["enc"] != "A256GCM"
    {
        return Err(invalid());
    }
    field(header, "kid")?;
    Ok(())
}
pub fn jwe_header(message: &str) -> Result<Value> {
    let h = message
        .split_once('.')
        .map(|(h, _)| h)
        .filter(|h| h.len() <= 65536)
        .ok_or_else(invalid)?;
    let v = strict_json(&unb64(h)?)?;
    check_headers(&v)?;
    Ok(v)
}
pub fn encrypt(key: &PublicKey, kid: &str, mut header: Value, plaintext: &[u8]) -> Result<String> {
    if !header.is_object() || header.get("epk").is_some() {
        return Err(invalid());
    }
    let alg = if matches!(key, PublicKey::Rsa { .. }) {
        RSA
    } else {
        ECDH
    };
    if header.get("alg").is_some_and(|s| s != alg)
        || header.get("enc").is_some_and(|s| s != "A256GCM")
    {
        return Err(invalid());
    }
    header["kid"] = kid.into();
    header["alg"] = alg.into();
    header["enc"] = "A256GCM".into();
    check_headers(&header)?;
    let mut cek = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(cek.as_mut());
    let wrapped = match key {
        PublicKey::P256(k) => {
            let secret = p256::ecdh::EphemeralSecret::random(&mut OsRng);
            let public = p256::PublicKey::from(k);
            header["epk"] = PublicKey::P256(secret.public_key().into()).jwk();
            kdf(secret.diffie_hellman(&public).raw_secret_bytes(), &header)?
                .wrap_vec(cek.as_ref())
                .map_err(|_| invalid())?
        }
        PublicKey::P384(k) => {
            let secret = p384::ecdh::EphemeralSecret::random(&mut OsRng);
            let public = p384::PublicKey::from(k);
            header["epk"] = PublicKey::P384(secret.public_key().into()).jwk();
            kdf(secret.diffie_hellman(&public).raw_secret_bytes(), &header)?
                .wrap_vec(cek.as_ref())
                .map_err(|_| invalid())?
        }
        PublicKey::Rsa { n, e } => {
            let key = rsa::PublicKeyComponents { n, e }
                .try_into()
                .map_err(|_| invalid())?;
            let key = rsa::OaepPublicEncryptingKey::new(key).map_err(|_| invalid())?;
            let mut out = vec![0; key.ciphertext_size()];
            key.encrypt(&OAEP_SHA256_MGF1SHA256, cek.as_ref(), &mut out, None)
                .map_err(|_| invalid())?;
            out
        }
        _ => return Err(Error::invalid("key does not support encryption")),
    };
    let encoded = b64(serde_json::to_vec(&header)?);
    let mut iv = [0; 12];
    OsRng.fill_bytes(&mut iv);
    let encrypted = Aes256Gcm::new((&*cek).into())
        .encrypt(
            &Nonce::from(iv),
            Payload {
                aad: encoded.as_bytes(),
                msg: plaintext,
            },
        )
        .map_err(|_| invalid())?;
    let (ciphertext, tag) = encrypted.split_at(encrypted.len() - 16);
    Ok(format!(
        "{encoded}.{}.{}.{}.{}",
        b64(wrapped),
        b64(iv),
        b64(ciphertext),
        b64(tag)
    ))
}
pub fn decrypt(key: &PrivateKey, message: &str) -> Result<(Value, Zeroizing<Vec<u8>>)> {
    let mut parts = message.split('.');
    let (Some(aad), Some(wrapped), Some(iv), Some(ciphertext), Some(tag), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return Err(invalid());
    };
    let header = jwe_header(message)?;
    let mut ct = unb64(ciphertext)?;
    let iv: [u8; 12] = unb64(iv)?.try_into().map_err(|_| invalid())?;
    let tag = unb64(tag)?;
    if tag.len() != 16 || wrapped.len() > 1400 {
        return Err(invalid());
    }
    ct.extend_from_slice(&tag);
    let wrapped = unb64(wrapped)?;
    let mut cek = Zeroizing::new([0; 32]);
    match (key, field(&header, "alg")?) {
        (PrivateKey::Rsa(_), RSA) => {
            let rsa = rsa::PrivateDecryptingKey::from_pkcs8(key.pkcs8()?.as_bytes())
                .map_err(|_| invalid())?;
            let rsa = rsa::OaepPrivateDecryptingKey::new(rsa).map_err(|_| invalid())?;
            let mut out = Zeroizing::new(vec![0; rsa.min_output_size()]);
            let plain = rsa
                .decrypt(&OAEP_SHA256_MGF1SHA256, &wrapped, &mut out, None)
                .map_err(|_| invalid())?;
            if plain.len() != 32 {
                return Err(invalid());
            }
            cek.copy_from_slice(plain);
        }
        (_, ECDH) => {
            if wrapped.len() != 40 {
                return Err(invalid());
            }
            let kek = match (key, PublicKey::from_jwk(&header["epk"])?) {
                (PrivateKey::P256(k), PublicKey::P256(p)) => kdf(
                    p256::ecdh::diffie_hellman(k.as_nonzero_scalar(), p.as_affine())
                        .raw_secret_bytes(),
                    &header,
                )?,
                (PrivateKey::P384(k), PublicKey::P384(p)) => kdf(
                    p384::ecdh::diffie_hellman(k.as_nonzero_scalar(), p.as_affine())
                        .raw_secret_bytes(),
                    &header,
                )?,
                _ => return Err(invalid()),
            };
            kek.unwrap(&wrapped, cek.as_mut()).map_err(|_| invalid())?;
        }
        _ => return Err(invalid()),
    }
    let plaintext = Aes256Gcm::new((&*cek).into())
        .decrypt(
            &Nonce::from(iv),
            Payload {
                aad: aad.as_bytes(),
                msg: &ct,
            },
        )
        .map_err(|_| invalid())?;
    Ok((header, Zeroizing::new(plaintext)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Algorithm;
    #[tokio::test]
    async fn encrypt_authenticate_and_reject_tampering() {
        for alg in [Algorithm::P256, Algorithm::P384, Algorithm::Rsa] {
            let key = PrivateKey::generate(alg).await.unwrap();
            let jwe = encrypt(
                &key.public(),
                "kid",
                serde_json::json!({"apu":"YQ"}),
                b"message",
            )
            .unwrap();
            assert_eq!(decrypt(&key, &jwe).unwrap().1.as_slice(), b"message");
            let (prefix, _) = jwe.rsplit_once('.').unwrap();
            assert!(decrypt(&key, &format!("{prefix}.AAAAAAAAAAAAAAAAAAAAAA")).is_err());
        }
    }
}
