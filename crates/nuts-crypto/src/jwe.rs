//! Compact JWE. The default algorithms come from crypto/jwx/algorithm.go
//! at v6.2.23. Restrict explicit overrides to authenticated asymmetric modes.
mod content;
use crate::{PrivateKey, PublicKey, strict_json};
use aws_lc_rs::{
    key_wrap::{self, AesKek, KeyWrap},
    rsa,
};
use content::Encryption;
use nuts_core::{BODY_LIMIT, Error, Result, b64, field, unb64};
use rand::{RngCore, rngs::OsRng};
use serde_json::Value;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;
const ECDH: &str = "ECDH-ES+A256KW";
const RSA: &str = "RSA-OAEP-256";

fn invalid() -> Error {
    Error::invalid("invalid encrypted message")
}

#[derive(Clone, Copy)]
enum Agreement {
    Rsa(&'static rsa::OaepAlgorithm),
    Direct,
    Wrap128,
    Wrap256,
}
impl Agreement {
    fn parse(header: &Value) -> Result<Self> {
        match field(header, "alg")? {
            "ECDH-ES" => Ok(Self::Direct),
            "ECDH-ES+A128KW" => Ok(Self::Wrap128),
            ECDH => Ok(Self::Wrap256),
            RSA => Ok(Self::Rsa(&rsa::OAEP_SHA256_MGF1SHA256)),
            "RSA-OAEP-384" => Ok(Self::Rsa(&rsa::OAEP_SHA384_MGF1SHA384)),
            "RSA-OAEP-512" => Ok(Self::Rsa(&rsa::OAEP_SHA512_MGF1SHA512)),
            _ => Err(invalid()),
        }
    }

    /// RFC 7518 section 4.6.2. Direct ECDH derives the full CEK. In
    /// wrapping mode, derive a separate KEK bound to the algorithm ID.
    fn derive(self, shared: &[u8], header: &Value, cek: &mut [u8]) -> Result<Option<AesKek>> {
        let (target, cipher, mut wrapping) = match self {
            Self::Wrap128 => ("alg", Some(&key_wrap::AES_128), Zeroizing::new(vec![0; 16])),
            Self::Wrap256 => ("alg", Some(&key_wrap::AES_256), Zeroizing::new(vec![0; 32])),
            Self::Direct => ("enc", None, Zeroizing::new(Vec::new())),
            Self::Rsa(_) => return Err(invalid()),
        };
        let output = if cipher.is_some() {
            wrapping.as_mut_slice()
        } else {
            cek
        };
        let alg = field(header, target)?.as_bytes();
        let party = |key| match header.get(key) {
            None => Ok(Vec::new()),
            Some(v) => unb64(v.as_str().ok_or_else(invalid)?),
        };
        let apu = party("apu")?;
        let apv = party("apv")?;
        let bits = (output.len() as u32 * 8).to_be_bytes();
        for (i, dest) in output.chunks_mut(32).enumerate() {
            let mut hash = Sha256::new();
            hash.update(((i + 1) as u32).to_be_bytes());
            hash.update(shared);
            for item in [alg, &apu, &apv] {
                hash.update((item.len() as u32).to_be_bytes());
                hash.update(item);
            }
            hash.update(bits);
            let block = Zeroizing::new(<[u8; 32]>::from(hash.finalize()));
            dest.copy_from_slice(&block[..dest.len()]);
        }
        cipher
            .map(|c| AesKek::new(c, &wrapping).map_err(|_| invalid()))
            .transpose()
    }

    fn wrap(self, key: &PublicKey, header: &mut Value, cek: &mut [u8]) -> Result<Vec<u8>> {
        if !matches!(self, Self::Direct) {
            OsRng.fill_bytes(cek);
        }
        let kek = match key {
            PublicKey::P256(k) => {
                let secret = p256::ecdh::EphemeralSecret::random(&mut OsRng);
                header["epk"] = PublicKey::P256(secret.public_key().into()).jwk();
                self.derive(
                    secret
                        .diffie_hellman(&p256::PublicKey::from(k))
                        .raw_secret_bytes(),
                    header,
                    cek,
                )?
            }
            PublicKey::P384(k) => {
                let secret = p384::ecdh::EphemeralSecret::random(&mut OsRng);
                header["epk"] = PublicKey::P384(secret.public_key().into()).jwk();
                self.derive(
                    secret
                        .diffie_hellman(&p384::PublicKey::from(k))
                        .raw_secret_bytes(),
                    header,
                    cek,
                )?
            }
            PublicKey::Rsa { n, e } => {
                let Self::Rsa(alg) = self else {
                    return Err(invalid());
                };
                let key = rsa::PublicKeyComponents { n, e }
                    .try_into()
                    .map_err(|_| invalid())?;
                let key = rsa::OaepPublicEncryptingKey::new(key).map_err(|_| invalid())?;
                let mut out = vec![0; key.ciphertext_size()];
                key.encrypt(alg, cek, &mut out, None)
                    .map_err(|_| invalid())?;
                return Ok(out);
            }
            _ => return Err(Error::invalid("key does not support encryption")),
        };
        let Some(kek) = kek else {
            return Ok(Vec::new());
        };
        let mut wrapped = vec![0; cek.len() + 8];
        kek.wrap(cek, &mut wrapped).map_err(|_| invalid())?;
        Ok(wrapped)
    }

    fn recover(
        self,
        key: &PrivateKey,
        header: &Value,
        wrapped: &[u8],
        cek: &mut [u8],
    ) -> Result<()> {
        if let Self::Rsa(alg) = self {
            if !matches!(key, PrivateKey::Rsa(_)) || header.get("epk").is_some() {
                return Err(invalid());
            }
            let rsa = rsa::PrivateDecryptingKey::from_pkcs8(key.pkcs8()?.as_bytes())
                .map_err(|_| invalid())?;
            let rsa = rsa::OaepPrivateDecryptingKey::new(rsa).map_err(|_| invalid())?;
            let mut out = Zeroizing::new(vec![0; rsa.min_output_size()]);
            let plain = rsa
                .decrypt(alg, wrapped, &mut out, None)
                .map_err(|_| invalid())?;
            if plain.len() != cek.len() {
                return Err(invalid());
            }
            cek.copy_from_slice(plain);
            return Ok(());
        }
        let expected = if matches!(self, Self::Direct) {
            0
        } else {
            cek.len() + 8
        };
        if wrapped.len() != expected {
            return Err(invalid());
        }
        let kek = match (key, PublicKey::from_jwk(&header["epk"])?) {
            (PrivateKey::P256(k), PublicKey::P256(p)) => self.derive(
                p256::ecdh::diffie_hellman(k.as_nonzero_scalar(), p.as_affine()).raw_secret_bytes(),
                header,
                cek,
            )?,
            (PrivateKey::P384(k), PublicKey::P384(p)) => self.derive(
                p384::ecdh::diffie_hellman(k.as_nonzero_scalar(), p.as_affine()).raw_secret_bytes(),
                header,
                cek,
            )?,
            _ => return Err(invalid()),
        };
        if let Some(kek) = kek {
            kek.unwrap(wrapped, cek).map_err(|_| invalid())?;
        }
        Ok(())
    }
}

fn modes(header: &Value) -> Result<(Agreement, Encryption)> {
    if !header.is_object()
        || ["zip", "crit", "jku", "x5u", "jwk"]
            .iter()
            .any(|k| header.get(k).is_some())
    {
        return Err(invalid());
    }
    field(header, "kid")?;
    Ok((
        Agreement::parse(header)?,
        Encryption::parse(field(header, "enc")?)?,
    ))
}

/// A parsed protected header is untrusted until decryption succeeds.
pub struct EncryptedMessage<'a> {
    header: Value,
    agreement: Agreement,
    encryption: Encryption,
    aad: &'a str,
    wrapped: &'a str,
    iv: &'a str,
    ciphertext: &'a str,
    tag: &'a str,
}
impl<'a> EncryptedMessage<'a> {
    pub fn parse(message: &'a str) -> Result<Self> {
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
        if aad.len() > 65536
            || wrapped.len() > 1400
            || iv.len() > 22
            || tag.len() > 43
            || ciphertext.len() > BODY_LIMIT * 2
        {
            return Err(invalid());
        }
        let header = strict_json(&unb64(aad)?)?;
        let (agreement, encryption) = modes(&header)?;
        Ok(Self {
            header,
            agreement,
            encryption,
            aad,
            wrapped,
            iv,
            ciphertext,
            tag,
        })
    }
    pub fn kid(&self) -> Result<&str> {
        field(&self.header, "kid")
    }
    pub fn decrypt(self, key: &PrivateKey) -> Result<(Value, Zeroizing<Vec<u8>>)> {
        let mut cek = Zeroizing::new(vec![0; self.encryption.key_size()]);
        self.agreement
            .recover(key, &self.header, &unb64(self.wrapped)?, &mut cek)
            .map_err(|_| invalid())?;
        let mut data = Zeroizing::new(unb64(self.ciphertext)?);
        self.encryption.decrypt(
            &cek,
            self.aad.as_bytes(),
            &unb64(self.iv)?,
            &unb64(self.tag)?,
            &mut data,
        )?;
        Ok((self.header, data))
    }
}
pub fn jwe_header(message: &str) -> Result<Value> {
    Ok(EncryptedMessage::parse(message)?.header)
}
pub fn decrypt(key: &PrivateKey, message: &str) -> Result<(Value, Zeroizing<Vec<u8>>)> {
    EncryptedMessage::parse(message)?.decrypt(key)
}
pub fn encrypt(key: &PublicKey, kid: &str, mut header: Value, plaintext: &[u8]) -> Result<String> {
    if !header.is_object() || header.get("epk").is_some() || plaintext.len() > BODY_LIMIT {
        return Err(invalid());
    }
    header["kid"] = kid.into();
    if header.get("alg").is_none() {
        header["alg"] = if matches!(key, PublicKey::Rsa { .. }) {
            RSA
        } else {
            ECDH
        }
        .into();
    }
    if header.get("enc").is_none() {
        header["enc"] = "A256GCM".into();
    }
    let (agreement, encryption) = modes(&header)?;
    let mut cek = Zeroizing::new(vec![0; encryption.key_size()]);
    let wrapped = agreement.wrap(key, &mut header, &mut cek)?;
    let aad = b64(serde_json::to_vec(&header)?);
    if aad.len() > 65536 {
        return Err(invalid());
    }
    let body = encryption.encrypt(&cek, aad.as_bytes(), plaintext)?;
    Ok(format!("{aad}.{}.{body}", b64(wrapped)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Algorithm;
    use serde_json::json;

    #[tokio::test]
    async fn authenticate_every_segment_and_enforce_algorithm_family() {
        for alg in [Algorithm::P256, Algorithm::P384, Algorithm::Rsa] {
            let key = PrivateKey::generate(alg).await.unwrap();
            let public = key.public();
            let (allowed, foreign): (&[&str], &str) = match alg {
                Algorithm::Rsa => (&[RSA, "RSA-OAEP-384", "RSA-OAEP-512"], ECDH),
                _ => (&[ECDH, "ECDH-ES", "ECDH-ES+A128KW"], RSA),
            };
            for alg in allowed {
                for enc in [
                    "A128GCM",
                    "A192GCM",
                    "A256GCM",
                    "A128CBC-HS256",
                    "A192CBC-HS384",
                    "A256CBC-HS512",
                ] {
                    let msg = encrypt(
                        &public,
                        "kid",
                        json!({"alg":alg,"enc":enc,"apu":"YQ","apv":"Yg"}),
                        b"message",
                    )
                    .unwrap();
                    assert_eq!(decrypt(&key, &msg).unwrap().1.as_slice(), b"message");
                    let mut parts: Vec<String> = msg.split('.').map(str::to_string).collect();
                    for i in 0..5 {
                        let original = parts[i].clone();
                        if i == 0 {
                            let mut header = jwe_header(&msg).unwrap();
                            header["extra"] = true.into();
                            parts[i] = b64(serde_json::to_vec(&header).unwrap());
                        } else if original.is_empty() {
                            parts[i] = "AA".into();
                        } else {
                            let mut bytes = unb64(&parts[i]).unwrap();
                            bytes[0] ^= 1;
                            parts[i] = b64(&bytes);
                        }
                        assert!(decrypt(&key, &parts.join(".")).is_err());
                        parts[i] = original;
                    }
                }
            }
            for bad in [
                json!({"alg":foreign}),
                json!({"alg":"RSA1_5"}),
                json!({"enc":"none"}),
                json!({"zip":"DEF"}),
                json!({"epk":{}}),
                json!({"jku":"invalid"}),
            ] {
                assert!(encrypt(&public, "kid", bad, b"message").is_err());
            }
        }
    }
}
