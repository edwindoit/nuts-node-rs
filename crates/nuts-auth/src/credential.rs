//! Experimental browser-initiated OpenID4VCI authorization-code client.
use super::{
    Auth,
    jar::query,
    string_param,
    user::{ClientState, Flow, app_callback},
};
use axum::{
    Json,
    body::Bytes,
    extract::{Path, State},
    http::StatusCode,
};
use nuts_core::{Error, Result, digest, field, now, random_token, values};
use nuts_crypto::strict_json;
use reqwest::Method;
use serde_json::{Value, json};

fn dependency() -> Error {
    Error::new(
        StatusCode::FAILED_DEPENDENCY,
        "cannot locate credential issuer endpoints",
    )
}
impl Auth {
    async fn issuance_metadata(&self, issuer: &str) -> Result<(String, std::sync::Arc<Value>)> {
        let url = self.well_known(issuer, "openid-credential-issuer")?;
        let data = self.0.http.get(url.as_str()).await?.success()?;
        let md = strict_json(&data.body)?;
        if md.get("credential_issuer").is_some_and(|s| s != issuer) {
            return Err(dependency());
        }
        let endpoint = field(&md, "credential_endpoint")?;
        self.endpoint(issuer, endpoint)?;
        let servers = values(&md["authorization_servers"]);
        if servers.len() > 4 {
            return Err(dependency());
        }
        for target in servers {
            if let Some(server) = target.as_str()
                && let Ok(config) = self.metadata(server).await
            {
                return Ok((endpoint.into(), config));
            }
        }
        Ok((endpoint.into(), self.metadata(issuer).await?))
    }
    pub(super) async fn complete_issuance(
        &self,
        did: &str,
        issuer: &str,
        endpoint: &str,
        token: &Value,
    ) -> Result<()> {
        let (bearer, nonce) = nuts_vcr::openid4vci::credential_grant(token)?;
        let signer = self.0.vcr.vdr.signer(did).await?;
        let mut claims = json!({"iss":did,"aud":[issuer],"iat":now()});
        if let Some(n) = nonce {
            claims["nonce"] = n.into()
        }
        let proof = signer.key.jws(
            json!({"typ":"openid4vci-proof+jwt","kid":signer.kid}),
            &serde_json::to_vec(&claims)?,
            false,
        )?;
        let request = self
            .0
            .http
            .request(Method::POST, endpoint)?
            .bearer_auth(bearer)
            .json(&json!({"proof":{"proof_type":"jwt","jwt":proof}}));
        let reply = self.0.http.send(request).await?.success()?;
        let mut body = strict_json(&reply.body)?;
        let mut raw = body
            .get_mut("credential")
            .map(Value::take)
            .ok_or_else(dependency)?;
        if let Some(text) = raw.as_str().filter(|s| s.trim_start().starts_with('{')) {
            raw = strict_json(text.as_bytes())?
        }
        self.0.vcr.put_wallet(did, &raw, false).await
    }
}
pub(super) async fn request(
    State(a): State<Auth>,
    Path(subject): Path<String>,
    body: Bytes,
) -> Result<Json<Value>> {
    let request = strict_json(&body)?;
    let did = field(&request, "wallet_did")?;
    if did != a.subject(&subject).await? {
        return Err(Error::invalid("wallet DID does not belong to the subject"));
    }
    let app = app_callback(string_param(&request, "redirect_uri")?, a.0.strict)?;
    let issuer = string_param(&request, "issuer")?;
    let details = request["authorization_details"]
        .as_array()
        .filter(|v| v.len() <= 32 && v.iter().all(Value::is_object))
        .ok_or_else(|| Error::invalid("invalid authorization_details"))?;
    let (credential_endpoint, metadata) = a
        .issuance_metadata(issuer)
        .await
        .map_err(|_| dependency())?;
    let endpoint = field(&metadata, "authorization_endpoint")?;
    let client = ClientState {
        subject: subject.clone(),
        did: did.into(),
        app,
        endpoint: field(&metadata, "token_endpoint")?.into(),
        verifier: random_token(),
        flow: Flow::Credential {
            issuer: field(&metadata, "issuer")?.into(),
            credential_endpoint,
        },
    };
    let state = a.client_state(&client).await?;
    let own = a.issuer(&subject);
    let redirect = query(
        endpoint,
        &[
            ("client_id", &own),
            ("client_id_scheme", "entity_id"),
            ("response_type", "code"),
            ("state", &state),
            ("redirect_uri", &format!("{own}/callback")),
            ("code_challenge", &digest(&client.verifier)),
            ("code_challenge_method", "S256"),
            ("authorization_details", &serde_json::to_string(details)?),
        ],
    )?;
    Ok(Json(json!({"redirect_uri":redirect})))
}
