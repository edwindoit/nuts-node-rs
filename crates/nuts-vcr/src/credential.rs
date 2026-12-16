use crate::{Vcr, field, has, id, ld, lifetime, number, proof, singleton, strings, time_field};
use nuts_core::{Error, Result, now, parse_time, timestamp, unb64, values};
use nuts_crypto::{Compact, strict_json};
use nuts_vdr::Signer;
use serde_json::{Value, json};

/// A signed or holder-bound credential. The original wire representation is
/// retained for disclosure. The data model is used for policy evaluation.
#[derive(Clone)]
pub struct Credential {
    pub raw: Value,
    pub document: Value,
    pub id: String,
    pub issuer: String,
    pub subject: String,
    pub kind: String,
    pub proof_type: String,
    pub issued: i64,
    pub expires: Option<i64>,
}
impl Credential {
    pub fn format(&self) -> &'static str {
        if self.raw.is_string() {
            "jwt_vc"
        } else {
            "ldp_vc"
        }
    }
    pub fn valid_at(&self, at: i64) -> bool {
        if self.raw.is_string() {
            self.issued <= at && self.expires.is_none_or(|t| t > at)
        } else {
            lifetime(self.issued, self.expires, at).is_ok()
        }
    }
    pub fn subject_data(&self) -> &Value {
        values(&self.document["credentialSubject"])
            .first()
            .unwrap_or(&Value::Null)
    }
    /// Reconstruct an already verified database record. All fresh inputs
    /// go through verify_credential before reaching a wallet or policy.
    pub(crate) fn stored(raw: &str) -> Result<Self> {
        let raw = crate::parse_raw(raw)?;
        let (document, header) = decode_document(&raw)?;
        Self::from_document(raw, document, header)
    }
    fn from_document(raw: Value, mut document: Value, header: Option<Value>) -> Result<Self> {
        if raw.is_string() != header.is_some() {
            return Err(Error::invalid("inconsistent credential representation"));
        }
        let id = field(&document, "id")?.to_owned();
        let issuer = field(&document, "issuer")?.to_owned();
        let cs = &document["credentialSubject"];
        let subject = field(cs, "id")?.to_owned();
        if id.len() > 8320
            || issuer.len() > 8192
            || subject.len() > 8192
            || !issuer.starts_with("did:")
            || !has(&document, "@context", ld::VC)
            || !has(&document, "type", "VerifiableCredential")
        {
            return Err(Error::invalid(
                "invalid credential identifier, context or type",
            ));
        }
        let types = strings(&document["type"])?;
        if types.len() > 2 {
            return Err(Error::invalid("at most two credential types are allowed"));
        }
        let kind = types
            .iter()
            .filter_map(Value::as_str)
            .find(|&s| s != "VerifiableCredential")
            .unwrap_or("VerifiableCredential")
            .to_owned();
        let issued = parse_time(field(&document, "issuanceDate")?)?;
        let expires = time_field(&document, "expirationDate")?;
        if kind == "NutsOrganizationCredential" || kind == "NutsAuthorizationCredential" {
            if !has(&document, "@context", ld::NUTS)
                || id
                    .split_once('#')
                    .is_none_or(|(did, s)| did != issuer || s.is_empty())
                || !subject.starts_with("did:")
            {
                return Err(Error::invalid("invalid Nuts credential ID or context"));
            }
            if kind == "NutsOrganizationCredential" {
                for key in ["name", "city"] {
                    if field(&cs["organization"], key)?.trim().is_empty() {
                        return Err(Error::invalid("empty organization field"));
                    }
                }
            } else {
                validate_authorization(cs)?;
            }
        }
        if kind == "X509Credential" {
            let protected = header
                .as_ref()
                .ok_or_else(|| Error::invalid("X509Credential requires a JWT"))?;
            nuts_vdr::validate_x509_assertions(&issuer, cs, protected, issued, expires)?;
        }
        if document.get("credentialStatus").is_some() {
            if !has(&document, "@context", ld::STATUS)
                || values(&document["credentialStatus"]).is_empty()
                || values(&document["credentialStatus"]).len() > 4
            {
                return Err(Error::invalid("invalid status context or count"));
            }
            for entry in values(&document["credentialStatus"]) {
                crate::status::Entry::parse(entry)?;
            }
        }
        let proof_type = if let Some(protected) = header {
            field(&protected, "alg")?.to_owned()
        } else {
            values(&raw["proof"])
                .first()
                .and_then(|p| p["type"].as_str())
                .unwrap_or_default()
                .to_owned()
        };
        if raw.is_object()
            && kind == "NutsAuthorizationCredential"
            && document["credentialSubject"]["resources"]
                .as_array()
                .is_some_and(Vec::is_empty)
        {
            // Empty sets produce no RDF. Keep the Go wire form in raw, but
            // never use that property to satisfy a presence constraint.
            document["credentialSubject"]
                .as_object_mut()
                .ok_or_else(Error::internal)?
                .remove("resources");
        }
        // v6.2.23 pe.matchConstraint uses the decoded JWT struct (plural
        // fields) but VC.MarshalJSON for linked data (singleton collapse).
        // Normalize once so the compiled JSON paths can borrow this value.
        for key in [
            "@context",
            "type",
            "credentialSubject",
            "credentialStatus",
            "proof",
        ] {
            if let Some(value) = document.get_mut(key) {
                if raw.is_string() || key == "@context" {
                    if !value.is_array() {
                        *value = Value::Array(vec![value.take()]);
                    }
                } else if let Value::Array(items) = value
                    && items.len() == 1
                {
                    *value = items[0].take();
                }
            }
        }
        Ok(Self {
            raw,
            proof_type,
            document,
            id,
            issuer,
            subject,
            kind,
            issued,
            expires,
        })
    }
}
fn validate_authorization(cs: &Value) -> Result<()> {
    if field(cs, "purposeOfUse")?.trim().is_empty() {
        return Err(Error::invalid("missing purpose of use"));
    }
    for r in values(&cs["resources"]) {
        let ops = values(&r["operations"]);
        if field(r, "path")?.trim().is_empty()
            || ops.is_empty()
            || ops.iter().any(|v| {
                v.as_str().is_none_or(|s| {
                    !matches!(
                        s.to_ascii_lowercase().as_str(),
                        "read"
                            | "vread"
                            | "update"
                            | "patch"
                            | "delete"
                            | "history"
                            | "create"
                            | "search"
                            | "document"
                    )
                })
            })
        {
            return Err(Error::invalid("invalid resource path or operation"));
        }
    }
    Ok(())
}

// Used only for routing a did:jwk key lookup, restoring authenticated
// records, or reporting the explicitly requested holder-only proof result.
fn peek_claims(jws: &Compact<'_>) -> Result<Value> {
    let (_, segment) = jws
        .signing_input()
        .split_once('.')
        .ok_or_else(|| Error::invalid("invalid JWT"))?;
    strict_json(&unb64(segment)?)
}
pub(super) fn decode_document(raw: &Value) -> Result<(Value, Option<Value>)> {
    if let Some(token) = raw.as_str() {
        let signed = Compact::parse_iam(token)?;
        Ok((
            from_claims(peek_claims(&signed)?)?,
            Some(signed.into_header()),
        ))
    } else {
        Ok((normalize_subject(raw.clone())?, None))
    }
}
fn normalize_subject(mut doc: Value) -> Result<Value> {
    if let Some(Value::Array(items)) = doc.get_mut("credentialSubject") {
        let [one] = items.as_mut_slice() else {
            return Err(Error::invalid("expected one credential subject"));
        };
        doc["credentialSubject"] = one.take();
    }
    if !doc["credentialSubject"].is_object() {
        return Err(Error::invalid("missing credential subject"));
    }
    Ok(doc)
}
fn merge(doc: &mut Value, key: &str, val: &str) -> Result<()> {
    if doc.get(key).is_some_and(|s| s != val) {
        return Err(Error::invalid("JWT and VC claims conflict"));
    }
    doc[key] = val.into();
    Ok(())
}
fn from_claims(mut claims: Value) -> Result<Value> {
    let vc = claims
        .get_mut("vc")
        .map(Value::take)
        .ok_or_else(|| Error::invalid("missing vc"))?;
    let mut doc = normalize_subject(vc)?;
    let claims = &claims;
    if doc.get("proof").is_some() {
        return Err(Error::invalid(
            "JWT credentials may not contain nested proofs",
        ));
    }
    merge(&mut doc, "issuer", field(claims, "iss")?)?;
    merge(&mut doc, "id", field(claims, "jti")?)?;
    if let Some(sub) = claims.get("sub") {
        merge(
            &mut doc["credentialSubject"],
            "id",
            sub.as_str()
                .ok_or_else(|| Error::invalid("invalid JWT subject"))?,
        )?;
    }
    let nbf = number(claims, "nbf")?
        .or(number(claims, "iat")?)
        .ok_or_else(|| Error::invalid("missing JWT issuance time"))?;
    for (name, t) in [
        ("issuanceDate", Some(nbf)),
        ("expirationDate", number(claims, "exp")?),
    ] {
        if let Some(epoch) = t {
            if time_field(&doc, name)?.is_some_and(|v| v != epoch) {
                return Err(Error::invalid("JWT and VC dates conflict"));
            }
            doc[name] = timestamp(epoch)?.into();
        }
    }
    Ok(doc)
}
impl Vcr {
    pub async fn issue(&self, request: &Value) -> Result<Credential> {
        let issuer = field(request, "issuer")?;
        if !issuer.starts_with("did:web:")
            || request.get("visibility").is_some()
            || request.get("publishToNetwork").is_some()
        {
            return Err(Error::invalid("unsupported issuer or network option"));
        }
        let expires = time_field(request, "expirationDate")?;
        let status = match request.get("withStatusList2021Revocation") {
            Some(Value::Bool(b)) => *b,
            None if expires.is_some() => false,
            _ => {
                return Err(Error::invalid(
                    "withStatusList2021Revocation is required without expirationDate",
                ));
            }
        };
        let signer = self.vdr.signer(issuer).await?;
        let mut template = request.clone();
        if status {
            template["credentialStatus"] = self.allocate_status(issuer).await?
        } else if request.get("credentialStatus").is_some() {
            return Err(Error::invalid("custom status entries are not supported"));
        }
        let credential = self.sign_template(&signer, &template).await?;
        self.store_issued(&credential).await?;
        Ok(credential)
    }
    /// For ephemeral self-attested credentials and issuer transactions.
    pub async fn sign_template(&self, signer: &Signer, template: &Value) -> Result<Credential> {
        let mut contexts = strings(&template["@context"])?;
        if contexts.is_empty() {
            contexts.push(ld::NUTS.into())
        }
        if !contexts.iter().any(|c| c == ld::VC) {
            contexts.insert(0, ld::VC.into())
        }
        let mut types = strings(&template["type"])?;
        if types.is_empty() {
            return Err(Error::invalid("missing credential type"));
        }
        if !types.iter().any(|t| t == "VerifiableCredential") {
            types.push("VerifiableCredential".into())
        }
        if types.len() > 2 {
            return Err(Error::invalid("expected one additional credential type"));
        }
        let issued = now();
        let expires = time_field(template, "expirationDate")?;
        if expires.is_some_and(|t| t <= issued) {
            return Err(Error::invalid("expiration must be in the future"));
        }
        let cs = normalize_subject(template.clone())?["credentialSubject"].take();
        let subject = field(&cs, "id")?.to_owned();
        if !subject.starts_with("did:") || subject.len() > 370 || subject.contains(['#', '?', ' '])
        {
            return Err(Error::invalid("invalid credential subject DID"));
        }
        let mut doc = json!({"@context":contexts,"type":singleton(types),"id":id(&signer.did),"issuer":signer.did,"issuanceDate":timestamp(issued)?,"credentialSubject":cs});
        if let Some(t) = expires {
            doc["expirationDate"] = timestamp(t)?.into()
        }
        if let Some(status) = template.get("credentialStatus") {
            doc["credentialStatus"] = status.clone();
            if !has(&doc, "@context", ld::STATUS) {
                doc["@context"]
                    .as_array_mut()
                    .ok_or_else(Error::internal)?
                    .push(ld::STATUS.into())
            }
        }
        let raw = match template
            .get("format")
            .map(|v| v.as_str().unwrap_or("invalid"))
            .unwrap_or("ldp_vc")
        {
            "ldp_vc" => {
                self.contexts
                    .sign(doc.clone(), signer, json!({"created":doc["issuanceDate"]}))
                    .await?
            }
            "jwt_vc" => {
                let mut vc = json!({"@context":doc["@context"],"type":values(&doc["type"]),"credentialSubject":[doc["credentialSubject"]]});
                if let Some(status) = doc.get("credentialStatus") {
                    vc["credentialStatus"] = json!(values(status))
                }
                let mut claims = json!({"jti":doc["id"],"iss":signer.did,"sub":subject,"iat":issued,"nbf":issued,"vc":vc});
                if let Some(t) = expires {
                    claims["exp"] = t.into()
                }
                signer.key.jwt(&signer.kid, &claims)?.into()
            }
            _ => return Err(Error::invalid("unsupported credential format")),
        };
        if raw.is_object() {
            doc = raw.clone()
        }
        let header = raw
            .as_str()
            .map(Compact::parse_iam)
            .transpose()?
            .map(Compact::into_header);
        Credential::from_document(raw, doc, header)
    }
    /// Authentication and profile checks without an outbound status fetch.
    /// Used for status list credentials which must not themselves refer to
    /// another status list.
    pub(crate) async fn authenticate_credential(&self, raw: &Value, at: i64) -> Result<Credential> {
        let (document, header) = if let Some(token) = raw.as_str() {
            let jws = Compact::parse_iam(token)?;
            let fallback;
            let kid = match jws.header().get("kid") {
                Some(Value::String(k)) if k.starts_with("did:jwk:") && !k.contains('#') => {
                    fallback = format!("{k}#0");
                    &fallback
                }
                Some(Value::String(k)) => k,
                None => {
                    let peek = peek_claims(&jws)?;
                    let issuer = field(&peek, "iss")?;
                    if !issuer.starts_with("did:jwk:") {
                        return Err(Error::invalid("missing signing key ID"));
                    }
                    fallback = format!("{issuer}#0");
                    &fallback
                }
                _ => return Err(Error::invalid("invalid signing key ID")),
            };
            let key = self
                .vdr
                .key(kid, "assertionMethod", Some(jws.header()))
                .await?;
            let claims = jws.claims(&key)?;
            nuts_crypto::check_times_at(&claims, at, 0, false)?;
            if kid.split_once('#').map(|x| x.0) != Some(field(&claims, "iss")?) {
                return Err(Error::invalid(
                    "credential issuer or issuance time mismatch",
                ));
            }
            (from_claims(claims)?, Some(jws.into_header()))
        } else {
            self.contexts.verify(&self.vdr, raw, true).await?;
            let p = proof(raw)?;
            lifetime(
                parse_time(field(p, "created")?)?,
                time_field(p, "expires")?,
                at,
            )?;
            (normalize_subject(raw.clone())?, None)
        };
        let credential = Credential::from_document(raw.clone(), document, header)?;
        lifetime(credential.issued, credential.expires, at)?;
        Ok(credential)
    }
    pub async fn verify_credential(&self, raw: &Value, at: i64) -> Result<Credential> {
        let credential = self.authenticate_credential(raw, at).await?;
        if self.revoked(&credential).await? {
            return Err(Error::invalid("credential is revoked"));
        }
        Ok(credential)
    }
    /// Construct a claim to embed in an authenticated holder presentation.
    /// This does not produce an independently verifiable credential.
    pub fn self_attested(
        &self,
        holder: &str,
        kind: &str,
        mut subject: Value,
    ) -> Result<Credential> {
        if !subject.is_object() || subject.get("id").is_some_and(|s| s != holder) {
            return Err(Error::invalid("invalid self-attested subject"));
        }
        subject["id"] = holder.into();
        let issued = nuts_core::now();
        let raw = json!({"@context":[ld::VC,ld::NUTS],"type":["VerifiableCredential",kind],
            "id":uuid::Uuid::new_v4().to_string(),"issuanceDate":nuts_core::timestamp(issued)?,
            "issuer":holder,"credentialSubject":subject});
        self.holder_assertion(&raw, holder, issued)
    }
    /// Prepare a self-attestation supplied by the application's wallet owner.
    /// The node supplies the issuer, subject and an absolute identifier so
    /// that all these fields are part of the linked-data proof graph.
    pub fn self_attest_template(&self, holder: &str, template: &Value) -> Result<Credential> {
        let mut raw = normalize_subject(template.clone())?;
        if raw.get("issuer").is_some()
            || raw["credentialSubject"].get("id").is_some()
            || !raw["credentialSubject"].is_object()
            || raw.get("proof").is_some()
        {
            return Err(Error::invalid(
                "self-asserted credentials must omit proof, issuer and credentialSubject.id",
            ));
        }
        let issued = nuts_core::now();
        raw["issuer"] = holder.into();
        raw["credentialSubject"]["id"] = holder.into();
        if raw.get("id").is_none() {
            raw["id"] = uuid::Uuid::new_v4().urn().to_string().into()
        }
        if raw.get("issuanceDate").is_none() {
            raw["issuanceDate"] = nuts_core::timestamp(issued)?.into()
        }
        self.holder_assertion(&raw, holder, issued)
    }
    /// The issuer and subject are authenticated by the enclosing signed
    /// presentation. This path is never used for standalone credentials.
    pub(crate) fn holder_assertion(
        &self,
        raw: &Value,
        holder: &str,
        at: i64,
    ) -> Result<Credential> {
        let doc = normalize_subject(raw.clone())?;
        if doc.get("proof").is_some()
            || doc["issuer"] != holder
            || doc["credentialSubject"]["id"] != holder
            || doc.get("credentialStatus").is_some()
        {
            return Err(Error::invalid("invalid holder assertion"));
        }
        let credential = Credential::from_document(raw.clone(), doc, None)?;
        lifetime(credential.issued, credential.expires, at)?;
        Ok(credential)
    }
}
