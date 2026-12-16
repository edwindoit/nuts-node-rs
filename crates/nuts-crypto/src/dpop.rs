use crate::{Compact, PrivateKey, PublicKey, check_times};
use nuts_core::{Error, Result, digest, field, now, random_token, secret_eq};
use nuts_storage::Store;
use serde_json::json;
use url::Url;

pub struct ProofTarget<'a> {
    pub method: &'a str,
    pub url: &'a str,
    pub access_token: Option<&'a str>,
    pub thumbprint: Option<&'a str>,
    pub nonce: Option<&'a str>,
}
impl<'a> ProofTarget<'a> {
    pub fn new(method: &'a str, url: &'a str) -> Self {
        Self {
            method,
            url,
            access_token: None,
            thumbprint: None,
            nonce: None,
        }
    }
}
fn canonical(s: &str) -> Result<Url> {
    if s.len() > 8192
        || s.contains('\\')
        || s.chars().any(|c| c.is_control() || c.is_whitespace())
        || !s
            .split_once("://")
            .is_some_and(|(_, authority)| !authority.starts_with('/'))
    {
        return Err(Error::invalid("invalid htu"));
    }
    let mut url = Url::parse(s)?;
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(Error::invalid("invalid htu"));
    }
    url.set_query(None);
    url.set_fragment(None);
    Ok(url)
}
pub struct Dpop;
impl Dpop {
    pub fn issue(key: &PrivateKey, t: ProofTarget<'_>) -> Result<String> {
        if t.method.is_empty()
            || !t
                .method
                .bytes()
                .all(|c| c.is_ascii_uppercase() || c == b'-')
        {
            return Err(Error::invalid("invalid htm"));
        }
        let mut jwk = key.public().jwk();
        jwk["alg"] = key.algorithm().name().into();
        // The Go resource verifier compares the original spelling of the
        // authority. Preserve it in the signed request target after validation.
        canonical(t.url)?;
        let htu = t
            .url
            .split(['?', '#'])
            .next()
            .ok_or_else(|| Error::invalid("invalid htu"))?;
        let mut body = json!({"jti":random_token(),"iat":now(),"htu":htu,"htm":t.method});
        if let Some(token) = t.access_token {
            body["ath"] = digest(token).into()
        }
        if let Some(nonce) = t.nonce {
            body["nonce"] = nonce.into()
        }
        key.jws(
            json!({"typ":"dpop+jwt","jwk":jwk}),
            &serde_json::to_vec(&body)?,
            false,
        )
    }
    /// Validate every binding before atomically consuming the jti. A bad
    /// request cannot burn the proof for its intended resource.
    pub async fn verify(
        store: &Store,
        token: &str,
        t: ProofTarget<'_>,
        skew: i64,
    ) -> Result<String> {
        if token.len() > 16384 {
            return Err(Error::invalid("DPoP proof too long"));
        }
        let jws = Compact::parse(token)?;
        if jws.header["typ"] != "dpop+jwt"
            || jws.header.get("x5c").is_some()
            || jws.header.get("kid").is_some()
            || !matches!(
                jws.alg()?,
                "EdDSA" | "ES256" | "ES384" | "ES512" | "PS256" | "PS384" | "PS512"
            )
        {
            return Err(Error::invalid("invalid DPoP header"));
        }
        let jwk = &jws.header["jwk"];
        if jwk.get("alg").is_some_and(|a| a != &jws.header["alg"]) {
            return Err(Error::invalid("DPoP algorithm mismatch"));
        }
        let key = PublicKey::from_jwk(jwk)?;
        let claims = jws.claims(&key)?;
        check_times(&claims, skew, false)?;
        let jti = field(&claims, "jti")?;
        let iat = claims["iat"]
            .as_i64()
            .ok_or_else(|| Error::invalid("missing iat"))?;
        if jti.len() > 256 || iat < now() - 60 - skew {
            return Err(Error::invalid("invalid or expired DPoP proof"));
        }
        let jkt = key.thumbprint();
        if t.thumbprint.is_some_and(|s| !secret_eq(s, &jkt)) {
            return Err(Error::invalid("jkt mismatch"));
        }
        if field(&claims, "htm")? != t.method
            || canonical(field(&claims, "htu")?)? != canonical(t.url)?
        {
            return Err(Error::invalid("DPoP method or URL mismatch"));
        }
        if let Some(access) = t.access_token {
            if access.is_empty() || !secret_eq(field(&claims, "ath")?, &digest(access)) {
                return Err(Error::invalid("ath/token claim mismatch"));
            }
        } else if claims.get("ath").is_some() {
            return Err(Error::invalid("unexpected ath"));
        }
        if let Some(nonce) = t.nonce
            && !secret_eq(field(&claims, "nonce")?, nonce)
        {
            return Err(Error::invalid("nonce mismatch"));
        }
        store
            .once("dpop", &format!("{jkt}:{jti}"), iat + 61 + skew)
            .await?;
        Ok(jkt)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::Algorithm;
    #[tokio::test]
    async fn checks_binding_then_consumes_once() {
        let db = Store::memory().await.unwrap();
        let key = PrivateKey::generate(Algorithm::P256).await.unwrap();
        let thumb = key.public().thumbprint();
        let make = || ProofTarget {
            method: "GET",
            url: "https://site.test/a?b=1",
            thumbprint: Some(&thumb),
            access_token: Some("token"),
            nonce: Some("one"),
        };
        let jwt = Dpop::issue(&key, make()).unwrap();
        for wrong in [
            ProofTarget {
                method: "PUT",
                ..make()
            },
            ProofTarget {
                url: "https://site.test:123/a",
                ..make()
            },
            ProofTarget {
                nonce: Some("two"),
                ..make()
            },
            ProofTarget {
                access_token: Some("other"),
                ..make()
            },
        ] {
            assert!(Dpop::verify(&db, &jwt, wrong, 5).await.is_err());
        }
        assert_eq!(Dpop::verify(&db, &jwt, make(), 5).await.unwrap(), thumb);
        assert!(Dpop::verify(&db, &jwt, make(), 5).await.is_err());
    }
}
