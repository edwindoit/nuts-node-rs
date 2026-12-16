//! RFC 021 service access. The presentation and DPoP proof use separate
//! nonces and lifetime checks. A failed signature never consumes a VP nonce.
use super::{
    Auth, OAuth, OAuthResult, VPTOKEN,
    access::{Evidence, Received},
    form, string_param, use_dpop,
};
use axum::{
    Json,
    body::Bytes,
    extract::{Path, State},
    http::{HeaderMap, header},
    response::{IntoResponse, Response},
};
use nuts_core::{Error, Result, digest, field, now, random_token, timestamp, values};
use nuts_crypto::{Dpop, ProofTarget, strict_json};
use nuts_vcr::{Credential, Presentation, pe::Definition, raw_string};
use reqwest::Method;
use serde_json::{Value, json};
use std::sync::Arc;
use url::Url;

pub(super) fn parse_vps(input: &str) -> Result<Vec<Value>> {
    let data = input.trim();
    let raw = if data.starts_with(['[', '{', '"']) {
        strict_json(data.as_bytes())?
    } else {
        Value::String(data.into())
    };
    let entries = match raw {
        Value::Array(a) => a,
        other => vec![other],
    };
    if entries.is_empty()
        || entries.len() > 8
        || entries.iter().any(|e| !e.is_string() && !e.is_object())
    {
        return Err(Error::invalid("invalid VP envelope"));
    }
    Ok(entries)
}
pub(super) fn sender_matches(holder: &str, client: &str) -> bool {
    if client == holder {
        return true;
    }
    let (Ok(did), Ok(client)) = (nuts_vdr::web_url(holder), Url::parse(client)) else {
        return false;
    };
    did.authority() == client.authority()
        && matches!(client.scheme(), "https" | "http")
        && client.query().is_none()
        && client.fragment().is_none()
        && client.username().is_empty()
        && client.password().is_none()
}
impl Auth {
    async fn rfc021(
        &self,
        subject: &str,
        headers: &HeaderMap,
        params: &Value,
    ) -> OAuthResult<Value> {
        let client = string_param(params, "client_id")?;
        let scope = string_param(params, "scope")?;
        let issuer = self.issuer(subject);
        let entries = parse_vps(field(params, "assertion")?)?;
        let submission = strict_json(field(params, "presentation_submission")?.as_bytes())?;
        let policy = self.0.policies.resolve(&self.0.http, scope).await?;
        let def = policy.definition("organization")?;
        if policy.required("user") {
            return Err(OAuth::invalid("user presentation is required"));
        }
        let mut proofs = Vec::<Presentation>::with_capacity(entries.len());
        let at = now();
        for entry in &entries {
            let proof = self
                .0
                .vcr
                .verify_presentation(entry, at)
                .await
                .map_err(|_| OAuth::invalid("presentation verification failed"))?;
            let exp = proof.expires.ok_or_else(|| {
                OAuth::invalid("presentation is missing creation or expiration date")
            })?;
            if !(1..=5).contains(&exp.saturating_sub(proof.created))
                || exp <= at - self.0.skew.min(5)
                || proof.created > at + self.0.skew.min(5)
            {
                return Err(OAuth::invalid("presentation outside validity window"));
            }
            if !sender_matches(&proof.holder, client)
                || proofs.first().is_some_and(|p| p.holder != proof.holder)
            {
                return Err(OAuth::invalid("unexpected presentation holder"));
            }
            if !proof.audiences.contains(&issuer) {
                return Err(OAuth::invalid(
                    "presentation audience/domain is missing or does not match",
                ));
            }
            if proof
                .nonce
                .as_deref()
                .is_none_or(|s| s.is_empty() || s.len() > 256)
                || (entry.is_object()
                    && values(&entry["proof"])
                        .first()
                        .is_none_or(|p| p.get("nonce").is_none()))
            {
                return Err(OAuth::invalid("presentation has invalid/missing nonce"));
            }
            proofs.push(proof)
        }
        let fields = def
            .validate_envelope(&proofs, &submission)
            .map_err(|_| OAuth::invalid("invalid presentation submission"))?
            .fields;
        let jkt = self.proof(headers, &format!("{issuer}/token")).await?;
        for p in &proofs {
            let nonce = p
                .nonce
                .as_deref()
                .ok_or_else(|| OAuth::invalid("missing presentation nonce"))?;
            self.0
                .db
                .once("iam.vp-nonce", nonce, at + 20)
                .await
                .map_err(|_| OAuth::invalid("presentation nonce has already been used"))?;
        }
        let evidence =
            Evidence::organization(policy.raw.clone(), submission, entries, json!(fields))?;
        self.issue(&issuer, client, scope, evidence, jkt.as_deref())
            .await
            .map_err(|_| OAuth::server())
    }

    /// The caller checks metadata before selecting any credentials.
    pub(super) async fn submission(
        &self,
        did: &str,
        def: &Definition,
        extra: Vec<Credential>,
        audience: &str,
        nonce: &str,
        ttl: i64,
    ) -> Result<(Value, Value)> {
        let mut candidates = self.0.vcr.wallet(did, true).await?;
        candidates.extend(extra);
        let matched = def
            .select(&candidates)
            .map_err(|_| Error::precondition("missing credentials"))?;
        let credentials = matched.credentials(&candidates)?;
        let submission = def.submission(&candidates, &matched)?;
        let options = json!({"includeHolder":true,"domain":audience,"nonce":nonce,"challenge":nonce,
            "format":def.vp_format()?,"expires":timestamp(now()+ttl)?});
        let vp = self.0.vcr.present(did, &credentials, &options).await?;
        Ok((vp, submission))
    }
    pub(super) async fn call_token(
        &self,
        did: &str,
        url: &str,
        form: &[(&str, &str)],
        dpop: bool,
    ) -> Result<(Value, Option<String>)> {
        let mut request = self
            .0
            .http
            .request(Method::POST, url)?
            .header("Accept", "application/json")
            .form(form);
        let mut kid = None;
        if dpop {
            let signer = self.0.vcr.vdr.signer(did).await?;
            let proof = Dpop::issue(&signer.key, ProofTarget::new("POST", url))?;
            request = request.header("DPoP", proof);
            kid = Some(signer.kid);
        }
        let reply = self.0.http.send(request).await?;
        if !reply.status.is_success() {
            return Err(Error::upstream(
                "remote server refused access token request",
            ));
        }
        Ok((strict_json(&reply.body)?, kid))
    }

    async fn service_access(&self, subject: &str, body: &Value, refresh: bool) -> Result<Value> {
        let did = self.subject(subject).await?;
        let scope = string_param(body, "scope")?;
        let issuer = string_param(body, "authorization_server")?;
        let dpop = use_dpop(body)?;
        let cache_key = digest(serde_json::to_vec(&(subject, &did, body))?);
        if !refresh
            && let Some(entry) = self.0.received.get(&cache_key)
            && entry.reusable()
        {
            return Ok(entry.response());
        }
        let mut extra = Vec::new();
        if let Some(items) = body.get("credentials") {
            for template in items
                .as_array()
                .filter(|a| a.len() <= 32)
                .ok_or_else(|| Error::invalid("invalid credentials"))?
            {
                extra.push(self.0.vcr.self_attest_template(&did, template)?);
            }
        }
        let metadata = self.metadata(issuer).await?;
        if !values(&metadata["did_methods_supported"])
            .iter()
            .any(|v| v == "web")
        {
            return Err(Error::precondition("did method mismatch"));
        }
        let url = field(&metadata, "presentation_definition_endpoint")?;
        let req = self
            .0
            .http
            .request(Method::GET, url)?
            .query(&[("scope", scope)]);
        let result = self.0.http.send(req).await?.success()?;
        let definition = Definition::parse(&strict_json(&result.body)?)?;
        let (vp, map) = self
            .submission(&did, &definition, extra, issuer, &random_token(), 5)
            .await?;
        let form = [
            ("client_id", self.issuer(subject)),
            ("grant_type", VPTOKEN.to_owned()),
            ("assertion", raw_string(&vp)?),
            ("presentation_submission", map.to_string()),
            ("scope", scope.to_string()),
        ];
        let form = form.each_ref().map(|(name, val)| (*name, val.as_str()));
        let (response, kid) = self
            .call_token(&did, field(&metadata, "token_endpoint")?, &form, dpop)
            .await?;
        let result = Arc::new(Received::parse(&response, scope, kid)?);
        if result.reusable() {
            self.0.received.insert(cache_key, result.clone());
        }
        Ok(result.response())
    }
}
pub(super) async fn token(
    State(a): State<Auth>,
    Path(subject): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> OAuthResult<Response> {
    a.subject(&subject)
        .await
        .map_err(|_| OAuth::invalid("subject not found"))?;
    let params = form(&headers, &body)?;
    let token = match field(&params, "grant_type")? {
        VPTOKEN => a.rfc021(&subject, &headers, &params).await?,
        "authorization_code" => a.authorization_code(&subject, &headers, &params).await?,
        _ => {
            return Err(OAuth::new(
                "unsupported_grant_type",
                "grant_type is not supported",
            ));
        }
    };
    Ok(([(header::CACHE_CONTROL, "no-cache, no-store")], Json(token)).into_response())
}
pub(super) async fn request(
    State(a): State<Auth>,
    Path(subject): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response> {
    let refresh = headers
        .get(header::CACHE_CONTROL)
        .is_some_and(|v| v == "no-cache");
    let result = a
        .service_access(&subject, &strict_json(&body)?, refresh)
        .await
        .map_err(|e| e.at("RequestServiceAccessToken"))?;
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(result)).into_response())
}
