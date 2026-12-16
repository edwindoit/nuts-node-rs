use aws_lc_rs::{
    encoding::{AsDer, Pkcs8V1Der},
    rand::SystemRandom,
    rsa,
    signature::{self as sig, KeyPair as _},
};
use nuts_core::{Error, Result, b64, digest, field, unb64};
use p521::elliptic_curve::sec1::ToEncodedPoint;
use pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, LineEnding, SecretDocument};
use rand::rngs::OsRng;
use serde_json::{Value, json};
use signature::{Signer, Verifier};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Algorithm {
    Ed25519,
    P256,
    P384,
    Rsa,
}
impl Algorithm {
    pub fn name(self) -> &'static str {
        match self {
            Self::Ed25519 => "EdDSA",
            Self::P256 => "ES256",
            Self::P384 => "ES384",
            Self::Rsa => "PS256",
        }
    }
}

pub enum PrivateKey {
    Ed25519(ed25519_dalek::SigningKey),
    P256(p256::ecdsa::SigningKey),
    P384(p384::ecdsa::SigningKey),
    Rsa(Box<rsa::KeyPair>),
}
#[derive(Clone, Debug, PartialEq)]
pub enum PublicKey {
    Ed25519(ed25519_dalek::VerifyingKey),
    P256(p256::ecdsa::VerifyingKey),
    P384(p384::ecdsa::VerifyingKey),
    P521(p521::PublicKey),
    X25519([u8; 32]),
    Rsa { n: Vec<u8>, e: Vec<u8> },
}
fn invalid() -> Error {
    Error::invalid("invalid or unsupported key")
}
impl PrivateKey {
    pub async fn generate(alg: Algorithm) -> Result<Self> {
        tokio::task::spawn_blocking(move || {
            Ok(match alg {
                Algorithm::Ed25519 => {
                    Self::Ed25519(ed25519_dalek::SigningKey::generate(&mut OsRng))
                }
                Algorithm::P256 => Self::P256(p256::ecdsa::SigningKey::random(&mut OsRng)),
                Algorithm::P384 => Self::P384(p384::ecdsa::SigningKey::random(&mut OsRng)),
                Algorithm::Rsa => Self::Rsa(Box::new(
                    rsa::KeyPair::generate(rsa::KeySize::Rsa3072).map_err(|_| Error::internal())?,
                )),
            })
        })
        .await
        .map_err(|_| Error::internal())?
    }
    pub fn from_pkcs8(der: &[u8]) -> Result<Self> {
        if let Ok(k) = p256::ecdsa::SigningKey::from_pkcs8_der(der) {
            return Ok(Self::P256(k));
        }
        if let Ok(k) = p384::ecdsa::SigningKey::from_pkcs8_der(der) {
            return Ok(Self::P384(k));
        }
        if let Ok(k) = ed25519_dalek::SigningKey::from_pkcs8_der(der) {
            return Ok(Self::Ed25519(k));
        }
        let key = rsa::KeyPair::from_pkcs8(der).map_err(|_| invalid())?;
        if key.public_modulus_len() < 256 {
            return Err(invalid());
        }
        Ok(Self::Rsa(Box::new(key)))
    }
    pub fn from_pem(pem: &str) -> Result<Self> {
        let (label, der) = SecretDocument::from_pem(pem).map_err(|_| invalid())?;
        match label {
            "PRIVATE KEY" => Self::from_pkcs8(der.as_bytes()),
            "EC PRIVATE KEY" => p256::SecretKey::from_sec1_der(der.as_bytes())
                .map(|k| Self::P256(k.into()))
                .or_else(|_| {
                    p384::SecretKey::from_sec1_der(der.as_bytes()).map(|k| Self::P384(k.into()))
                })
                .map_err(|_| invalid()),
            "RSA PRIVATE KEY" => {
                let key = rsa::KeyPair::from_der(der.as_bytes()).map_err(|_| invalid())?;
                if key.public_modulus_len() < 256 {
                    return Err(invalid());
                }
                Ok(Self::Rsa(Box::new(key)))
            }
            _ => Err(invalid()),
        }
    }
    pub(crate) fn pkcs8(&self) -> Result<SecretDocument> {
        match self {
            Self::Ed25519(k) => k.to_pkcs8_der(),
            Self::P256(k) => k.to_pkcs8_der(),
            Self::P384(k) => k.to_pkcs8_der(),
            Self::Rsa(k) => {
                let der = AsDer::<Pkcs8V1Der>::as_der(k.as_ref()).map_err(|_| Error::internal())?;
                return SecretDocument::try_from(der.as_ref()).map_err(|_| Error::internal());
            }
        }
        .map_err(|_| Error::internal())
    }
    pub(crate) fn pem(&self) -> Result<Zeroizing<String>> {
        self.pkcs8()?
            .to_pem("PRIVATE KEY", LineEnding::LF)
            .map_err(|_| Error::internal())
    }
    pub fn algorithm(&self) -> Algorithm {
        match self {
            Self::P256(_) => Algorithm::P256,
            Self::P384(_) => Algorithm::P384,
            Self::Rsa(_) => Algorithm::Rsa,
            Self::Ed25519(_) => Algorithm::Ed25519,
        }
    }
    pub fn public(&self) -> PublicKey {
        match self {
            Self::P256(k) => PublicKey::P256(*k.verifying_key()),
            Self::P384(k) => PublicKey::P384(*k.verifying_key()),
            Self::Ed25519(k) => PublicKey::Ed25519(k.verifying_key()),
            Self::Rsa(k) => {
                let parts: rsa::PublicKeyComponents<Vec<u8>> = k.public_key().into();
                PublicKey::Rsa {
                    n: parts.n,
                    e: parts.e,
                }
            }
        }
    }
    pub fn sign(&self, data: &[u8]) -> Result<Vec<u8>> {
        match self {
            Self::Ed25519(k) => Ok(k.sign(data).to_bytes().to_vec()),
            Self::P256(k) => {
                let s: p256::ecdsa::Signature = k.try_sign(data).map_err(|_| Error::internal())?;
                Ok(s.to_bytes().to_vec())
            }
            Self::P384(k) => {
                let s: p384::ecdsa::Signature = k.try_sign(data).map_err(|_| Error::internal())?;
                Ok(s.to_bytes().to_vec())
            }
            Self::Rsa(k) => {
                let mut sig = vec![0; k.public_modulus_len()];
                k.sign(&sig::RSA_PSS_SHA256, &SystemRandom::new(), data, &mut sig)
                    .map_err(|_| Error::internal())?;
                Ok(sig)
            }
        }
    }
}
impl PublicKey {
    pub fn from_spki(der: &[u8]) -> Result<Self> {
        if let Ok(k) = p256::ecdsa::VerifyingKey::from_public_key_der(der) {
            return Ok(Self::P256(k));
        }
        if let Ok(k) = p384::ecdsa::VerifyingKey::from_public_key_der(der) {
            return Ok(Self::P384(k));
        }
        if let Ok(k) = p521::PublicKey::from_public_key_der(der) {
            return Ok(Self::P521(k));
        }
        if let Ok(k) = ed25519_dalek::VerifyingKey::from_public_key_der(der) {
            return Self::ed(k.as_bytes());
        }
        let k = rsa::PublicKey::from_der(der).map_err(|_| invalid())?;
        let parts: rsa::PublicKeyComponents<Vec<u8>> = (&k).into();
        Self::rsa(parts.n, parts.e)
    }
    pub fn ed(bytes: &[u8]) -> Result<Self> {
        let key = ed25519_dalek::VerifyingKey::from_bytes(bytes.try_into().map_err(|_| invalid())?)
            .map_err(|_| invalid())?;
        if key.is_weak() {
            return Err(invalid());
        }
        Ok(Self::Ed25519(key))
    }
    pub fn ec(curve: &str, bytes: &[u8]) -> Result<Self> {
        match curve {
            "P-256" => p256::ecdsa::VerifyingKey::from_sec1_bytes(bytes)
                .map(Self::P256)
                .map_err(|_| invalid()),
            "P-521" => p521::PublicKey::from_sec1_bytes(bytes)
                .map(Self::P521)
                .map_err(|_| invalid()),
            "P-384" => p384::ecdsa::VerifyingKey::from_sec1_bytes(bytes)
                .map(Self::P384)
                .map_err(|_| invalid()),
            _ => Err(invalid()),
        }
    }
    pub fn rsa(n: Vec<u8>, e: Vec<u8>) -> Result<Self> {
        if !(256..=1024).contains(&n.len())
            || (n.len() == 256 && n[0] < 128)
            || n[0] == 0
            || e.is_empty()
            || e[0] == 0
            || e.len() > 4
        {
            return Err(invalid());
        }
        let _: rsa::PublicEncryptingKey = rsa::PublicKeyComponents { n: &n, e: &e }
            .try_into()
            .map_err(|_| invalid())?;
        Ok(Self::Rsa { n, e })
    }
    /// Enforce optional RFC 7517 restrictions when a public JWK authorizes
    /// signature verification. Key agreement uses a different purpose.
    pub fn verification_jwk(jwk: &Value, algorithm: Option<&str>) -> Result<Self> {
        if jwk.get("use").is_some_and(|v| v != "sig")
            || jwk.get("key_ops").is_some_and(|v| {
                v.as_array()
                    .is_none_or(|ops| ops.len() != 1 || ops[0] != "verify")
            })
            || jwk.get("alg").is_some_and(|v| {
                v.as_str().is_none_or(|a| {
                    a.is_empty() || a == "none" || algorithm.is_some_and(|alg| a != alg)
                })
            })
        {
            return Err(Error::invalid("invalid JWK signature constraints"));
        }
        let key = Self::from_jwk(jwk)?;
        if matches!(key, Self::X25519(_)) {
            return Err(invalid());
        }
        Ok(key)
    }
    pub fn from_jwk(jwk: &Value) -> Result<Self> {
        if ["d", "k", "p", "q", "dp", "dq", "qi", "oth"]
            .iter()
            .any(|k| jwk.get(k).is_some())
        {
            return Err(Error::invalid("private JWK is forbidden"));
        }
        let key = match field(jwk, "kty")? {
            "OKP" if jwk["crv"] == "X25519" => {
                Self::X25519(unb64(field(jwk, "x")?)?.try_into().map_err(|_| invalid())?)
            }
            "OKP" if jwk["crv"] == "Ed25519" => Self::ed(&unb64(field(jwk, "x")?)?)?,
            "EC" => {
                let curve = field(jwk, "crv")?;
                let size = match curve {
                    "P-256" => 32,
                    "P-384" => 48,
                    "P-521" => 66,
                    _ => return Err(invalid()),
                };
                let x = unb64(field(jwk, "x")?)?;
                let y = unb64(field(jwk, "y")?)?;
                if x.len() != size || y.len() != size {
                    return Err(invalid());
                }
                let mut bytes = [0; 133];
                bytes[0] = 4;
                bytes[1..size + 1].copy_from_slice(&x);
                bytes[size + 1..size * 2 + 1].copy_from_slice(&y);
                Self::ec(curve, &bytes[..size * 2 + 1])?
            }
            "RSA" => Self::rsa(unb64(field(jwk, "n")?)?, unb64(field(jwk, "e")?)?)?,
            _ => return Err(invalid()),
        };
        Ok(key)
    }
    pub fn jwk(&self) -> Value {
        match self {
            Self::Ed25519(k) => json!({"kty":"OKP","crv":"Ed25519","x":b64(k.as_bytes())}),
            Self::P521(k) => ec_jwk("P-521", k.to_encoded_point(false).as_bytes()),
            Self::X25519(k) => json!({"kty":"OKP","crv":"X25519","x":b64(k)}),
            Self::P256(k) => ec_jwk("P-256", k.to_encoded_point(false).as_bytes()),
            Self::P384(k) => ec_jwk("P-384", k.to_encoded_point(false).as_bytes()),
            Self::Rsa { n, e } => json!({"kty":"RSA","n":b64(n),"e":b64(e)}),
        }
    }
    pub fn thumbprint(&self) -> String {
        // Only the required members enter RFC 7638. Keep sorting independent
        // of downstream serde_json feature unification.
        let jwk = self.jwk();
        let ordered = jwk
            .as_object()
            .into_iter()
            .flatten()
            .collect::<BTreeMap<_, _>>();
        digest(serde_json::to_vec(&ordered).expect("only JWK string members"))
    }
    pub fn verify(&self, alg: &str, data: &[u8], signature: &[u8]) -> Result<()> {
        let bad = || Error::invalid("invalid signature");
        match (self, alg) {
            (Self::Ed25519(k), "EdDSA") => k
                .verify_strict(
                    data,
                    &ed25519_dalek::Signature::from_slice(signature).map_err(|_| bad())?,
                )
                .map_err(|_| bad()),
            (Self::P521(k), "ES512") => {
                p521::ecdsa::VerifyingKey::from_sec1_bytes(k.to_encoded_point(false).as_bytes())
                    .map_err(|_| bad())?
                    .verify(
                        data,
                        &p521::ecdsa::Signature::from_slice(signature).map_err(|_| bad())?,
                    )
                    .map_err(|_| bad())
            }
            (Self::P256(k), "ES256") => sig::UnparsedPublicKey::new(
                &sig::ECDSA_P256_SHA256_FIXED,
                k.to_encoded_point(false),
            )
            .verify(data, signature)
            .map_err(|_| bad()),
            (Self::P384(k), "ES384") => sig::UnparsedPublicKey::new(
                &sig::ECDSA_P384_SHA384_FIXED,
                k.to_encoded_point(false),
            )
            .verify(data, signature)
            .map_err(|_| bad()),
            (Self::Rsa { n, e }, alg) => {
                let params = match alg {
                    "PS256" => &sig::RSA_PSS_2048_8192_SHA256,
                    "PS384" => &sig::RSA_PSS_2048_8192_SHA384,
                    "PS512" => &sig::RSA_PSS_2048_8192_SHA512,
                    "RS512" => &sig::RSA_PKCS1_2048_8192_SHA512,
                    _ => return Err(bad()),
                };
                rsa::PublicKeyComponents { n, e }
                    .verify(params, data, signature)
                    .map_err(|_| bad())
            }
            _ => Err(bad()),
        }
    }
}
fn ec_jwk(curve: &str, sec1: &[u8]) -> Value {
    let (x, y) = sec1[1..].split_at(sec1.len() / 2);
    json!({"crv":curve,"kty":"EC","x":b64(x),"y":b64(y)})
}
