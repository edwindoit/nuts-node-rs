use crate::{
    Credential, Vcr, credential::decode_document, field, has, id, ld, lifetime, number, proof,
    singleton, strings, time_field,
};
use nuts_core::{Error, Result, now, parse_time, secret_eq, values};
use nuts_crypto::Compact;
use serde_json::{Value, json};
use std::collections::HashMap;

#[derive(Clone)]
pub struct Presentation {
    pub raw: Value,
    pub document: Value,
    pub credentials: Vec<Credential>,
    pub holder: String,
    pub id: String,
    pub created: i64,
    pub expires: Option<i64>,
    pub nonce: Option<String>,
    pub audiences: Vec<String>,
    pub claims: Value,
}
impl Presentation {
    pub fn format(&self) -> &'static str {
        if self.raw.is_string() {
            "jwt_vp"
        } else {
            "ldp_vp"
        }
    }
    /// Bind the presentation to the verifier and the outstanding challenge.
    /// The caller consumes that challenge atomically in its protocol session.
    pub fn check_binding(&self, nonce: &str, audience: &str) -> Result<()> {
        if nonce.is_empty()
            || self.nonce.as_deref().is_none_or(|s| !secret_eq(s, nonce))
            || !self.audiences.iter().any(|a| a == audience)
        {
            return Err(Error::invalid("presentation audience or nonce mismatch"));
        }
        Ok(())
    }
}
fn invalid() -> Error {
    Error::invalid("invalid verifiable presentation")
}
fn wrong_holder() -> Error {
    Error::invalid("credential(s) must be presented by subject")
}
fn text<'a>(v: &'a Value, k: &str) -> Result<Option<&'a str>> {
    v.get(k).map(|_| field(v, k)).transpose()
}
fn mixed() -> Error {
    Error::invalid("JWT credentials require a jwt_vp to bind their bytes to the holder signature")
}
impl Vcr {
    pub async fn create_presentation(&self, request: &Value) -> Result<Value> {
        let raw = request["verifiableCredentials"]
            .as_array()
            .filter(|v| !v.is_empty() && v.len() <= 32)
            .ok_or_else(|| Error::invalid("verifiableCredentials needs 1 to 32 items"))?;
        let mut credentials = Vec::with_capacity(raw.len());
        let at = now();
        for r in raw {
            credentials.push(self.verify_credential(r, at).await?)
        }
        let signer = text(request, "signerDID")?.unwrap_or(&credentials[0].subject);
        let mut options = json!({});
        for key in [
            "type",
            "@context",
            "proofPurpose",
            "challenge",
            "domain",
            "expires",
            "format",
        ] {
            if let Some(v) = request.get(key) {
                options[key] = v.clone()
            }
        }
        self.present(signer, &credentials, &options).await
    }
    pub async fn present(
        &self,
        holder: &str,
        credentials: &[Credential],
        options: &Value,
    ) -> Result<Value> {
        let signer = self.vdr.signer(holder).await?;
        self.present_with(&signer, credentials, options).await
    }
    /// Ephemeral user wallets have a session-scoped signing key.
    pub async fn present_with(
        &self,
        signer: &nuts_vdr::Signer,
        credentials: &[Credential],
        options: &Value,
    ) -> Result<Value> {
        let holder = signer.did.as_str();
        let created = now();
        let expires = time_field(options, "expires")?;
        if expires.is_some_and(|t| t <= created) || credentials.len() > 32 {
            return Err(invalid());
        }
        if credentials
            .iter()
            .any(|c| c.subject != holder || !c.valid_at(created))
        {
            return Err(wrong_holder());
        }
        let jwt_credential = credentials.iter().any(|c| c.raw.is_string());
        let format =
            text(options, "format")?.unwrap_or(if jwt_credential { "jwt_vp" } else { "ldp_vp" });
        if format == "ldp_vp" && jwt_credential {
            return Err(mixed());
        }
        let mut contexts = vec![ld::VC.into()];
        let mut types = vec!["VerifiablePresentation".into()];
        contexts.extend(strings(&options["@context"])?);
        types.extend(strings(&options["type"])?);
        let mut vp = json!({"@context":contexts,"type":singleton(types)});
        if !credentials.is_empty() {
            vp["verifiableCredential"] =
                singleton(credentials.iter().map(|c| c.raw.clone()).collect())
        }
        if options["includeHolder"] == true {
            vp["holder"] = holder.into()
        }
        let id = id(holder);
        match format {
            "jwt_vp" => {
                let mut claims = json!({"sub":holder,"jti":id,"vp":vp,"nbf":created});
                if let Some(t) = expires {
                    claims["exp"] = t.into()
                }
                if let Some(n) = text(options, "nonce")? {
                    claims["nonce"] = n.into()
                }
                if let Some(a) = text(options, "domain")? {
                    claims["aud"] = json!([a])
                }
                if let Some(extra) = options.get("additionalClaims") {
                    for (k, v) in extra.as_object().ok_or_else(invalid)? {
                        if matches!(
                            k.as_str(),
                            "iss" | "sub" | "jti" | "vp" | "nbf" | "exp" | "aud" | "nonce" | "iat"
                        ) {
                            return Err(invalid());
                        }
                        claims[k] = v.clone()
                    }
                }
                Ok(signer.key.jwt(&signer.kid, &claims)?.into())
            }
            "ldp_vp" => {
                vp["id"] = id.into();
                let mut opts = json!({"created":nuts_core::timestamp(created)?});
                for key in ["challenge", "domain", "nonce", "expires", "proofPurpose"] {
                    if let Some(v) = text(options, key)? {
                        opts[key] = v.into()
                    }
                }
                self.contexts.sign(vp, signer, opts).await
            }
            _ => Err(Error::invalid("unsupported presentation format")),
        }
    }
    async fn authenticate_presentation(&self, raw: &Value, at: i64) -> Result<Presentation> {
        let (holder, doc, id, created, expires, nonce, audiences, claims) =
            if let Some(token) = raw.as_str() {
                let jws = Compact::parse(token)?;
                let kid = jws.kid()?;
                let key = self
                    .vdr
                    .key(kid, "assertionMethod", Some(jws.header()))
                    .await?;
                let claims = jws.claims(&key)?;
                let signer = kid.split_once('#').ok_or_else(invalid)?.0;
                if field(&claims, "sub")? != signer
                    || claims.get("iss").is_some_and(|i| i != signer)
                    || number(&claims, "iat")?.is_some_and(|t| t > at.saturating_add(5))
                {
                    return Err(wrong_holder());
                }
                let created = number(&claims, "nbf")?
                    .or(number(&claims, "iat")?)
                    .ok_or_else(invalid)?;
                let mut audiences = Vec::new();
                for a in values(&claims["aud"]) {
                    audiences.push(a.as_str().ok_or_else(invalid)?.to_owned())
                }
                let vp = claims["vp"].clone();
                if vp.get("proof").is_some() {
                    return Err(invalid());
                }
                (
                    signer.to_string(),
                    vp,
                    field(&claims, "jti")?.to_owned(),
                    created,
                    number(&claims, "exp")?,
                    text(&claims, "nonce")?.map(String::from),
                    audiences,
                    claims,
                )
            } else {
                if values(&raw["verifiableCredential"])
                    .iter()
                    .any(Value::is_string)
                {
                    return Err(mixed());
                }
                let holder = self.contexts.verify(&self.vdr, raw, false).await?;
                let p = proof(raw)?;
                let nonce = text(p, "nonce")?;
                let challenge = text(p, "challenge")?;
                if let (Some(a), Some(b)) = (nonce, challenge)
                    && !secret_eq(a, b)
                {
                    return Err(invalid());
                }
                (
                    holder,
                    raw.clone(),
                    field(raw, "id")?.to_owned(),
                    parse_time(field(p, "created")?)?,
                    time_field(p, "expires")?,
                    nonce.or(challenge).map(String::from),
                    text(p, "domain")?.into_iter().map(String::from).collect(),
                    Value::Null,
                )
            };
        lifetime(created, expires, at)?;
        if !has(&doc, "type", "VerifiablePresentation")
            || !has(&doc, "@context", ld::VC)
            || doc.get("holder").is_some_and(|h| h != &holder)
            || id.len() > 1024
            || values(&doc["verifiableCredential"]).len() > 32
        {
            return Err(invalid());
        }
        Ok(Presentation {
            raw: raw.clone(),
            holder,
            document: doc,
            id,
            created,
            expires,
            nonce,
            audiences,
            credentials: Vec::new(),
            claims,
        })
    }
    pub async fn verify_presentation(&self, raw: &Value, at: i64) -> Result<Presentation> {
        let mut p = self.authenticate_presentation(raw, at).await?;
        let mut seen = HashMap::new();
        for v in values(&p.document["verifiableCredential"]) {
            let c = if v.is_object() && v.get("proof").is_none() && p.document["holder"] == p.holder
            {
                let assertion = self.holder_assertion(v, &p.holder, at)?;
                if p.raw.is_object()
                    && !assertion.id.contains(':')
                    && (!ld::go_employee(v) || p.created.abs_diff(assertion.issued) > 5)
                {
                    return Err(invalid());
                }
                assertion
            } else {
                self.verify_credential(v, at).await?
            };
            if c.subject != p.holder {
                return Err(wrong_holder());
            }
            // Basic PEX can require one copy of the same credential per
            // descriptor. Each is verified above. An ID must never resolve
            // to two different pieces of evidence.
            if let Some(prev) = seen.insert(c.id.clone(), p.credentials.len())
                && p.credentials[prev].raw != c.raw
            {
                return Err(Error::invalid("conflicting credential in presentation"));
            }
            p.credentials.push(c);
        }
        Ok(p)
    }
    /// The verification endpoint can request a holder proof check only.
    /// Return the embedded wire data, never a set of validated credentials.
    pub(crate) async fn proof_only(&self, raw: &Value, at: i64) -> Result<Value> {
        let p = self.authenticate_presentation(raw, at).await?;
        let credentials = values(&p.document["verifiableCredential"]);
        for v in credentials {
            let doc = decode_document(v)?;
            if doc["credentialSubject"]["id"] != p.holder {
                return Err(wrong_holder());
            }
        }
        Ok(json!(credentials))
    }
}
