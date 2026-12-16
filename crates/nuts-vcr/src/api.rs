use crate::{Vcr, field, time_field};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{OriginalUri, Path, Query, State},
    http::StatusCode,
    routing::{delete, get, post},
};
use nuts_core::{Error, Result, now};
use nuts_crypto::strict_json;
use serde::Deserialize;
use serde_json::{Value, json};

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
            .with_state(self.clone())
    }
    pub fn public(&self) -> Router {
        Router::new()
            .route("/statuslist/{did}/{page}", get(status_list))
            .with_state(self.clone())
            .merge(self.issuance_routes())
    }
}
async fn issue(State(v): State<Vcr>, body: Bytes) -> Result<Json<Value>> {
    Ok(Json(
        v.issue(&strict_json(&body)?)
            .await
            .map_err(|e| e.at("IssueVC"))?
            .raw,
    ))
}
async fn resolve(State(v): State<Vcr>, Path(id): Path<String>) -> Result<Json<Value>> {
    Ok(Json(
        v.registered(&id).await.map_err(|e| e.at("ResolveVC"))?.raw,
    ))
}
async fn search(State(v): State<Vcr>, body: Bytes) -> Result<Json<Value>> {
    let request = strict_json(&body)?;
    let records = v
        .search_registry(
            &request["query"],
            request["searchOptions"]["allowUntrustedIssuer"] == true,
        )
        .await
        .map_err(|e| e.at("SearchVCs"))?;
    Ok(Json(v.results(records).await?))
}
#[derive(Deserialize)]
struct Search {
    issuer: String,
    #[serde(rename = "credentialType")]
    kind: String,
    subject: Option<String>,
}
async fn search_issued(State(v): State<Vcr>, Query(q): Query<Search>) -> Result<Json<Value>> {
    let records = v
        .issued_by(&q.issuer, &q.kind, q.subject.as_deref())
        .await?;
    Ok(Json(v.results(records).await?))
}
async fn revoke(State(v): State<Vcr>, Path(id): Path<String>) -> Result<StatusCode> {
    v.revoke(&id).await.map_err(|e| e.at("RevokeVC"))?;
    Ok(StatusCode::NO_CONTENT)
}
async fn verify_vc(State(v): State<Vcr>, body: Bytes) -> Result<Json<Value>> {
    let request = strict_json(&body)?;
    let raw = request
        .get("verifiableCredential")
        .ok_or_else(|| Error::invalid("missing credential"))?;
    // The pinned verifier only gates did:nuts credentials on local trust.
    Ok(Json(match v.verify_credential(raw, now()).await {
        Ok(_) => json!({"validity":true}),
        Err(e) => json!({"validity":false,"message":e.detail}),
    }))
}
async fn verify_vp(State(v): State<Vcr>, body: Bytes) -> Result<Json<Value>> {
    let request = strict_json(&body)?;
    let raw = request
        .get("verifiablePresentation")
        .ok_or_else(|| Error::invalid("missing presentation"))?;
    let at = time_field(&request, "validAt")?.unwrap_or_else(now);
    let result = if request["verifyCredentials"] == false {
        v.proof_only(raw, at).await
    } else {
        v.verify_presentation(raw, at)
            .await
            .map(|p| Value::Array(p.credentials.into_iter().map(|c| c.raw).collect()))
    };
    Ok(Json(match result {
        Ok(credentials) => json!({"validity":true,"credentials":credentials}),
        Err(e) => json!({"validity":false,"message":e.detail}),
    }))
}
async fn present(State(v): State<Vcr>, body: Bytes) -> Result<Json<Value>> {
    Ok(Json(
        v.create_presentation(&strict_json(&body)?)
            .await
            .map_err(|e| e.at("CreateVP"))?,
    ))
}
async fn wallet(State(v): State<Vcr>, Path(subject): Path<String>) -> Result<Json<Value>> {
    let did = v.vdr.subject_did(&subject).await?;
    let records = v.wallet(&did, true).await?;
    Ok(Json(Value::Array(
        records.into_iter().map(|c| c.raw).collect(),
    )))
}
async fn search_wallet(State(v): State<Vcr>, Path(subject): Path<String>) -> Result<Json<Value>> {
    let did = v.vdr.subject_did(&subject).await?;
    let records = v.wallet(&did, false).await?;
    Ok(Json(v.results(records).await?))
}
async fn load(
    State(v): State<Vcr>,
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
    State(v): State<Vcr>,
    Path((subject, id)): Path<(String, String)>,
) -> Result<StatusCode> {
    let did = v.vdr.subject_did(&subject).await?;
    v.remove(&did, &id)
        .await
        .map_err(|e| e.at("RemoveCredentialFromWallet"))?;
    Ok(StatusCode::NO_CONTENT)
}
async fn update(v: Vcr, body: Bytes, enabled: bool) -> Result<StatusCode> {
    let request = strict_json(&body)?;
    v.change_trust(
        field(&request, "credentialType")?,
        field(&request, "issuer")?,
        enabled,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}
async fn trust(State(v): State<Vcr>, body: Bytes) -> Result<StatusCode> {
    update(v, body, true).await
}
async fn untrust(State(v): State<Vcr>, body: Bytes) -> Result<StatusCode> {
    update(v, body, false).await
}
async fn trusted(State(v): State<Vcr>, Path(kind): Path<String>) -> Result<Json<Vec<String>>> {
    Ok(Json(v.issuers(&kind, true).await?))
}
async fn untrusted(State(v): State<Vcr>, Path(kind): Path<String>) -> Result<Json<Vec<String>>> {
    Ok(Json(v.issuers(&kind, false).await?))
}
async fn status_list(
    State(v): State<Vcr>,
    OriginalUri(uri): OriginalUri,
    Path((did, page)): Path<(String, i64)>,
) -> Result<Json<Value>> {
    let raw = uri.path().rsplit('/').nth(1).unwrap_or_default();
    let did = if raw.starts_with("did:") && !raw.contains("%25") {
        raw
    } else {
        &did
    };
    Ok(Json(
        v.status_list(did, page)
            .await
            .map_err(|e| e.at("StatusList"))?,
    ))
}
