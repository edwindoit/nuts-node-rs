use axum::{
    extract::{Request, State},
    http::{StatusCode, header::AUTHORIZATION},
    middleware::Next,
    response::{IntoResponse, Response},
};
use nuts_core::{Config, Error, Result, field};
use nuts_crypto::{Compact, PublicKey, audience, check_times};
use ssh_key::{
    AuthorizedKeys, HashAlg,
    public::{EcdsaPublicKey, KeyData},
};
use std::{collections::HashMap, sync::Arc};
use uuid::Uuid;

struct Principal {
    issuer: String,
    key: PublicKey,
}
pub struct Access {
    aud: String,
    keys: HashMap<String, Arc<Principal>>,
}

impl Access {
    pub async fn load(cfg: &Config) -> Result<Option<Self>> {
        if cfg.get("http.internal.auth.type").is_empty() {
            return Ok(None);
        }
        let aud = match cfg.get("http.internal.auth.audience") {
            "" => hostname::get()?
                .into_string()
                .map_err(|_| Error::invalid("invalid hostname"))?,
            v => v.to_owned(),
        };
        let text =
            tokio::fs::read_to_string(cfg.get("http.internal.auth.authorizedkeyspath")).await?;
        Ok(Some(Self::parse(aud, &text)?))
    }
    fn parse(aud: String, text: &str) -> Result<Self> {
        let mut keys = HashMap::new();
        let bad = || Error::invalid("invalid authorized_keys entry");
        for entry in AuthorizedKeys::new(text) {
            let entry = entry.map_err(|_| bad())?;
            let ssh = entry.public_key();
            let issuer = ssh.comment().split('#').next().unwrap_or_default().trim();
            if issuer.is_empty() {
                continue;
            }
            let key = match ssh.key_data() {
                KeyData::Ed25519(v) => PublicKey::ed(&v.0)?,
                KeyData::Ecdsa(EcdsaPublicKey::NistP256(p)) => {
                    PublicKey::ec("P-256", p.as_bytes())?
                }
                KeyData::Ecdsa(EcdsaPublicKey::NistP521(p)) => {
                    PublicKey::ec("P-521", p.as_bytes())?
                }
                KeyData::Ecdsa(EcdsaPublicKey::NistP384(p)) => {
                    PublicKey::ec("P-384", p.as_bytes())?
                }
                KeyData::Rsa(r) => PublicKey::rsa(
                    r.n.as_positive_bytes().ok_or_else(bad)?.to_vec(),
                    r.e.as_positive_bytes().ok_or_else(bad)?.to_vec(),
                )?,
                _ => return Err(bad()),
            };
            let ids = [
                ssh.fingerprint(HashAlg::Sha256).to_string(),
                key.thumbprint(),
            ];
            let user = Arc::new(Principal {
                issuer: issuer.to_string(),
                key,
            });
            for id in ids {
                if keys.insert(id, user.clone()).is_some() {
                    return Err(Error::invalid("duplicate authorized key"));
                }
            }
        }
        if keys.is_empty() {
            return Err(Error::invalid("authorized_keys contains no usable signers"));
        }
        Ok(Self { aud, keys })
    }
    fn verify(&self, auth: &str) -> Result<&str> {
        let denied = || Error::forbidden("unauthorized");
        let mut parts = auth.split_whitespace();
        let (Some(scheme), Some(token), None) = (parts.next(), parts.next(), parts.next()) else {
            return Err(denied());
        };
        if !scheme.eq_ignore_ascii_case("bearer") || token.len() > 4096 {
            return Err(denied());
        }
        let signed = Compact::parse(token)?;
        if signed.header().get("jwk").is_some()
            || signed.header().get("x5c").is_some()
            || !matches!(
                signed.alg()?,
                "EdDSA" | "ES256" | "ES384" | "ES512" | "RS512" | "PS512"
            )
        {
            return Err(denied());
        }
        let actor = self.keys.get(signed.kid()?).ok_or_else(denied)?;
        let jwt = signed.claims(&actor.key)?;
        check_times(&jwt, 0, true)?;
        Uuid::parse_str(field(&jwt, "jti")?).map_err(|_| denied())?;
        field(&jwt, "sub")?;
        let iat = jwt["iat"].as_i64().ok_or_else(denied)?;
        let exp = jwt["exp"].as_i64().ok_or_else(denied)?;
        let nbf = jwt["nbf"].as_i64().ok_or_else(denied)?;
        if field(&jwt, "iss")? != actor.issuer
            || !audience(&jwt, &self.aud)
            || iat > nbf
            || exp.saturating_sub(iat) > 1470 * 60
        {
            return Err(denied());
        }
        Ok(&actor.issuer)
    }
}
pub async fn authorize(
    State(access): State<Arc<Access>>,
    request: Request,
    next: Next,
) -> Response {
    let mut auth = request.headers().get_all(AUTHORIZATION).iter();
    let principal = auth
        .next()
        .filter(|_| auth.next().is_none())
        .and_then(|v| v.to_str().ok())
        .and_then(|v| access.verify(v).ok());
    match principal {
        Some(issuer) => {
            tracing::info!(target:"audit",event="AccessGranted",issuer);
            next.run(request).await
        }
        None => {
            tracing::warn!(target:"audit",event="AccessDenied");
            (StatusCode::UNAUTHORIZED, "Unauthorized").into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nuts_core::now;
    use nuts_crypto::{Algorithm, PrivateKey};
    use serde_json::json;
    #[tokio::test]
    async fn ssh_and_jwk_fingerprints_and_claim_checks() {
        let key = PrivateKey::generate(Algorithm::Ed25519).await.unwrap();
        let PublicKey::Ed25519(pk) = key.public() else {
            panic!()
        };
        let ssh = ssh_key::PublicKey::new(
            KeyData::Ed25519(ssh_key::public::Ed25519PublicKey(pk.to_bytes())),
            "operator",
        );
        let auth = Access::parse("node".into(), &ssh.to_openssh().unwrap()).unwrap();
        let claims = json!({"aud":"node","iss":"operator","sub":"requester","iat":now()-1,"nbf":now()-1,"exp":now()+60,"jti":Uuid::new_v4()});
        for kid in [
            ssh.fingerprint(HashAlg::Sha256).to_string(),
            key.public().thumbprint(),
        ] {
            let bearer =
                |body: &serde_json::Value| format!("Bearer {}", key.jwt(&kid, body).unwrap());
            assert_eq!(auth.verify(&bearer(&claims)).unwrap(), "operator");
            for (name, value) in [
                ("aud", json!("different")),
                ("iss", json!("other")),
                ("jti", json!("no")),
                ("sub", json!("")),
                ("exp", json!(now() + 90000)),
                ("iat", json!(now() + 30)),
            ] {
                let mut bad = claims.clone();
                bad[name] = value;
                assert!(auth.verify(&bearer(&bad)).is_err());
            }
        }
    }
}
