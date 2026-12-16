use super::{Delta, Discovery, MAX_VP, Service};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, Query, RawQuery, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
};
use nuts_core::{Error, Result};
use nuts_crypto::strict_json;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use url::{Position, form_urlencoded};

impl Discovery {
    pub fn internal(&self) -> Router {
        Router::new()
            .route("/internal/discovery/v1", get(services))
            .route("/internal/discovery/v1/{service}", get(search))
            .route(
                "/internal/discovery/v1/{service}/{subject}",
                get(activation).post(activate).delete(deactivate),
            )
            .with_state(self.clone())
    }
    pub fn public(&self) -> Router {
        Router::new()
            .route("/discovery/{service}", get(delta).post(register))
            .layer(DefaultBodyLimit::max(MAX_VP + 2))
            .with_state(self.clone())
    }
}
async fn services(State(d): State<Discovery>) -> Json<Vec<Value>> {
    Json(d.0.services.values().map(|s| s.spec.clone()).collect())
}
async fn search(
    State(d): State<Discovery>,
    Path(id): Path<String>,
    RawQuery(q): RawQuery,
) -> Result<Json<Vec<Value>>> {
    let mut params = BTreeMap::new();
    for (key, value) in form_urlencoded::parse(q.as_deref().unwrap_or_default().as_bytes()) {
        params
            .entry(key.into_owned())
            .or_insert_with(|| value.into_owned());
    }
    let s = d.service(&id).map_err(|e| e.at("SearchPresentations"))?;
    d.search(s, params)
        .await
        .map(Json)
        .map_err(|e| e.at("SearchPresentations"))
}
type Subject = Path<(String, String)>;
async fn activation(
    State(d): State<Discovery>,
    Path((id, subject)): Subject,
) -> Result<Json<Value>> {
    let s = d.service(&id).map_err(|e| e.at("GetServiceActivation"))?;
    let did =
        d.0.vcr
            .vdr
            .subject_did(&subject)
            .await
            .map_err(|e| e.at("GetServiceActivation"))?;
    d.activation(s, &subject, &did)
        .await
        .map(Json)
        .map_err(|e| e.at("GetServiceActivation"))
}
async fn activate(
    State(d): State<Discovery>,
    Path((id, subject)): Subject,
    body: Bytes,
) -> Result<StatusCode> {
    let s = d
        .service(&id)
        .map_err(|e| e.at("ActivateServiceForSubject"))?;
    let params = if body.is_empty() {
        json!({})
    } else {
        let mut v = strict_json(&body)?;
        v.as_object_mut()
            .ok_or_else(|| Error::invalid("expected JSON object"))?
            .remove("registrationParameters")
            .filter(|p| !p.is_null())
            .unwrap_or_else(|| json!({}))
    };
    d.activate(s, &subject, params)
        .await
        .map_err(|e| e.at("ActivateServiceForSubject"))?;
    Ok(StatusCode::OK)
}
async fn deactivate(State(d): State<Discovery>, Path((id, subject)): Subject) -> Result<Response> {
    let s = d
        .service(&id)
        .map_err(|e| e.at("DeactivateServiceForSubject"))?;
    match d.deactivate(s, &subject).await {
        Err(e) if e.status == StatusCode::PRECONDITION_FAILED => {
            Ok((StatusCode::ACCEPTED, Json(json!({"reason":e.detail}))).into_response())
        }
        Err(e) => Err(e.at("DeactivateServiceForSubject")),
        Ok(()) => Ok(StatusCode::OK.into_response()),
    }
}
fn forwarding(s: &Service, headers: &HeaderMap) -> Result<()> {
    let target = &s.endpoint[Position::BeforeHost..Position::AfterPort];
    if !s.served
        && (headers.contains_key("x-nuts-discovery-forwarded")
            || headers
                .get("x-forwarded-host")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|h| h.eq_ignore_ascii_case(target)))
    {
        return Err(Error::upstream("discovery forwarding loop"));
    }
    Ok(())
}
#[derive(Deserialize)]
struct Cursor {
    #[serde(default)]
    timestamp: i64,
}
async fn delta(
    State(d): State<Discovery>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Query(c): Query<Cursor>,
) -> Result<Json<Delta>> {
    let s = d.service(&id).map_err(|e| e.at("GetPresentations"))?;
    forwarding(s, &headers)?;
    let result = if s.served {
        d.delta(s, c.timestamp).await
    } else {
        d.fetch(s, c.timestamp).await
    };
    result.map(Json).map_err(|e| e.at("GetPresentations"))
}
async fn register(
    State(d): State<Discovery>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<StatusCode> {
    let s = d.service(&id).map_err(|e| e.at("RegisterPresentation"))?;
    forwarding(s, &headers)?;
    d.register(s, strict_json(&body)?)
        .await
        .map_err(|e| e.at("RegisterPresentation"))?;
    Ok(StatusCode::CREATED)
}
