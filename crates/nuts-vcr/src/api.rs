use crate::{Vcr, field, repository, time_field};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{OriginalUri, Path, Query, State},
    http::{StatusCode, header},
    routing::{delete, get, post},
};
use nuts_core::{Error, Result, now, values};
use nuts_crypto::strict_json;
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;

impl Vcr {
    pub fn internal(&self) -> Router {
        Router::new()
            .route("/internal/vcr/v2/vc/{id}", get(resolve))
            .route("/internal/vcr/v2/search", post(search))
            .route("/internal/vcr/v2/issuer/vc", post(issue))
            .route("/internal/vcr/v2/issuer/vc/search", get(search_issued))
            .route("/internal/vcr/v2/issuer/vc/{id}", delete(revoke))
            .route("/internal/vcr/v2/verifier/vc", post(verify_vc))
            .route("/internal/vcr/v2/verifier/vp", post(verify_vp))
            .route(
                "/internal/vcr/v2/verifier/trust",
                post(trust).delete(untrust),
            )
            .route(
                "/internal/vcr/v2/verifier/{credentialType}/trusted",
                get(trusted),
            )
            .route(
                "/internal/vcr/v2/verifier/{credentialType}/untrusted",
                get(untrusted),
            )
            .route("/internal/vcr/v2/holder/vp", post(present))
            .route(
                "/internal/vcr/v2/holder/{subject}/vc",
                get(wallet).post(load),
            )
            .route("/internal/vcr/v2/holder/{subject}/vc/{id}", delete(remove))
            .route(
                "/internal/vcr/v2/holder/{subject}/vc/search",
                get(search_wallet),
            )
            .with_state(Arc::new(self.clone()))
    }
    pub fn public(&self) -> Router {
        Router::new()
            .route("/statuslist/{did}/{page}", get(status_list))
            .with_state(Arc::new(self.clone()))
            .merge(self.issuance_routes())
    }
}
async fn issue(State(v): State<Arc<Vcr>>, body: Bytes) -> Result<Json<Value>> {
    Ok(Json(
        v.issue(&strict_json(&body)?)
            .await
            .map_err(|e| e.at("IssueVC"))?
            .raw,
    ))
}
async fn resolve(State(v): State<Arc<Vcr>>, Path(id): Path<String>) -> Result<Json<Value>> {
    Ok(Json(
        v.registered(&id).await.map_err(|e| e.at("ResolveVC"))?.raw,
    ))
}
async fn search(State(v): State<Arc<Vcr>>, body: Bytes) -> Result<Json<Value>> {
    let request = strict_json(&body)?;
    if !request.is_object()
        || request
            .get("searchOptions")
            .is_some_and(|v| !v.is_null() && !v.is_object())
        || request["searchOptions"]
            .get("allowUntrustedIssuer")
            .is_some_and(|v| !v.is_boolean())
    {
        return Err(Error::invalid("invalid search options").at("SearchVCs"));
    }
    let records = v
        .search_registry(
            &request["query"],
            request["searchOptions"]["allowUntrustedIssuer"] == true,
        )
        .await
        .map_err(|e| e.at("SearchVCs"))?;
    // Registry search has already excluded expired and revoked credentials.
    Ok(Json(repository::results(
        records
            .into_iter()
            .map(|c| repository::entry(c.raw, None))
            .collect(),
    )))
}
#[derive(Deserialize)]
struct Search {
    issuer: Option<String>,
    #[serde(rename = "credentialType")]
    kind: Option<String>,
    subject: Option<String>,
}
async fn search_issued(
    State(v): State<Arc<Vcr>>,
    query: std::result::Result<Query<Search>, axum::extract::rejection::QueryRejection>,
) -> Result<Json<Value>> {
    let Query(q) = query.map_err(|_| Error::invalid("invalid credential search query"))?;
    let kind = q
        .kind
        .ok_or_else(|| Error::required_query("credentialType"))?;
    let issuer = q.issuer.ok_or_else(|| Error::required_query("issuer"))?;
    Ok(Json(
        v.search_issued(&issuer, &kind, q.subject.as_deref())
            .await?,
    ))
}
async fn revoke(State(v): State<Arc<Vcr>>, Path(id): Path<String>) -> Result<StatusCode> {
    v.revoke(&id).await.map_err(|e| e.at("RevokeVC"))?;
    Ok(StatusCode::NO_CONTENT)
}
fn evidence<'a>(request: &'a Value, key: &str) -> Result<Option<&'a Value>> {
    let request = request
        .as_object()
        .ok_or_else(|| Error::invalid("expected a verification request"))?;
    match request.get(key) {
        Some(Value::String(jwt)) if jwt.split('.').count() == 3 => {}
        Some(Value::Object(_)) | None => {}
        _ => return Err(Error::invalid("expected a JWT or linked data object").at("Operation")),
    }
    Ok(request.get(key))
}
async fn verify_vc(State(v): State<Arc<Vcr>>, body: Bytes) -> Result<Json<Value>> {
    let request = strict_json(&body)?;
    let Some(raw) = evidence(&request, "verifiableCredential")? else {
        return Ok(Json(
            json!({"validity":false,"message":"validation failed: type 'VerifiableCredential' is required"}),
        ));
    };
    // The pinned verifier only gates did:nuts credentials on local trust.
    Ok(Json(match v.verify_credential(raw, now()).await {
        Ok(_) => json!({"validity":true}),
        Err(e) => json!({"validity":false,"message":e.detail}),
    }))
}
async fn verify_vp(State(v): State<Arc<Vcr>>, body: Bytes) -> Result<Json<Value>> {
    let request = strict_json(&body)?;
    let raw = evidence(&request, "verifiablePresentation")?;
    if request
        .get("verifyCredentials")
        .is_some_and(|v| !v.is_boolean())
    {
        return Err(Error::invalid("invalid verifyCredentials option").at("VerifyVP"));
    }
    let at = time_field(&request, "validAt")?.unwrap_or_else(now);
    // In v6.2.23 signer extraction precedes the verification result.
    let raw = raw.ok_or_else(|| {
        Error::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "cannot determine subject of VP: unsupported presentation format: ",
        )
        .at("VerifyVP")
    })?;
    if raw.is_object() && values(&raw["proof"]).len() != 1 {
        return Err(Error::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "cannot determine subject of VP: presentation should have exactly 1 proof",
        )
        .at("VerifyVP"));
    }
    let result = if request["verifyCredentials"] == false {
        v.proof_only(raw, at).await
    } else {
        v.verify_presentation(raw, at)
            .await
            .map(|p| Value::Array(p.credentials.into_iter().map(|c| c.raw).collect()))
    };
    Ok(Json(match result {
        Ok(credentials) if credentials.as_array().is_some_and(Vec::is_empty) => {
            json!({"validity":true,"credentials":null})
        }
        Ok(credentials) => json!({"validity":true,"credentials":credentials}),
        Err(e) => json!({"validity":false,"message":e.detail}),
    }))
}
async fn present(State(v): State<Arc<Vcr>>, body: Bytes) -> Result<Json<Value>> {
    Ok(Json(
        v.create_presentation(&strict_json(&body)?)
            .await
            .map_err(|e| e.at("CreateVP"))?,
    ))
}
async fn wallet(State(v): State<Arc<Vcr>>, Path(subject): Path<String>) -> Result<Json<Value>> {
    let did = v.vdr.subject_did(&subject).await?;
    let records = v.wallet(&did, true).await?;
    Ok(Json(Value::Array(
        records.into_iter().map(|c| c.raw).collect(),
    )))
}
async fn search_wallet(
    State(v): State<Arc<Vcr>>,
    Path(subject): Path<String>,
) -> Result<Json<Value>> {
    let did = v.vdr.subject_did(&subject).await?;
    Ok(Json(v.search_wallet(&did).await?))
}
async fn load(
    State(v): State<Arc<Vcr>>,
    Path(subject): Path<String>,
    body: Bytes,
) -> Result<StatusCode> {
    let did = v.vdr.subject_did(&subject).await?;
    v.put_wallet(&did, &strict_json(&body)?, false)
        .await
        .map_err(|e| e.at("LoadVC"))?;
    Ok(StatusCode::NO_CONTENT)
}
async fn remove(
    State(v): State<Arc<Vcr>>,
    Path((subject, id)): Path<(String, String)>,
) -> Result<StatusCode> {
    let did = v.vdr.subject_did(&subject).await?;
    v.remove(&did, &id)
        .await
        .map_err(|e| e.at("RemoveCredentialFromWallet"))?;
    Ok(StatusCode::NO_CONTENT)
}
async fn update(v: Arc<Vcr>, body: Bytes, enabled: bool) -> Result<StatusCode> {
    let request = strict_json(&body)?;
    v.change_trust(
        field(&request, "credentialType")?,
        field(&request, "issuer")?,
        enabled,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}
async fn trust(State(v): State<Arc<Vcr>>, body: Bytes) -> Result<StatusCode> {
    update(v, body, true).await
}
async fn untrust(State(v): State<Arc<Vcr>>, body: Bytes) -> Result<StatusCode> {
    update(v, body, false).await
}
async fn trusted(State(v): State<Arc<Vcr>>, Path(kind): Path<String>) -> Result<Json<Vec<String>>> {
    Ok(Json(v.issuers(&kind, true).await?))
}
async fn untrusted(
    State(v): State<Arc<Vcr>>,
    Path(kind): Path<String>,
) -> Result<Json<Vec<String>>> {
    Ok(Json(v.issuers(&kind, false).await?))
}
async fn status_list(
    State(v): State<Arc<Vcr>>,
    OriginalUri(uri): OriginalUri,
    Path((did, page)): Path<(String, i64)>,
) -> Result<impl axum::response::IntoResponse> {
    let raw = uri.path().rsplit('/').nth(1).unwrap_or_default();
    let did = if raw.starts_with("did:") && !raw.contains("%25") {
        raw
    } else {
        &did
    };
    let body = v.status_list(did, page).await.map_err(|e| {
        if e.status == StatusCode::NOT_FOUND {
            Error::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "status list: credential not found",
            )
        } else {
            e
        }
        .at("StatusList")
    })?;
    Ok(([(header::CACHE_CONTROL, "max-age=300")], Json(body)))
}
