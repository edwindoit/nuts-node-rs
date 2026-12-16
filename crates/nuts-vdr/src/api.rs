use crate::Vdr;
use axum::{
    Json, Router,
    body::Bytes,
    extract::{OriginalUri, Path, Query, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use nuts_core::{Error, JsonBody, Result, field, values};
use nuts_crypto::{encrypt, strict_json};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;

impl Vdr {
    pub fn internal(&self) -> Router {
        Router::new()
            .route("/internal/vdr/v2/did/{did}", get(resolve))
            .route("/internal/vdr/v2/subject", post(create).get(list))
            .route(
                "/internal/vdr/v2/subject/{id}",
                get(dids).delete(deactivate),
            )
            .route(
                "/internal/vdr/v2/subject/{id}/service",
                post(create_service).get(services),
            )
            .route(
                "/internal/vdr/v2/subject/{id}/service/{serviceId}",
                post(update_service).delete(delete_service),
            )
            .route(
                "/internal/vdr/v2/subject/{id}/verificationmethod",
                post(add_method),
            )
            .route("/internal/crypto/v1/encrypt_jwe", post(encrypt_jwe))
            .with_state(self.clone())
    }
    pub fn public(&self) -> Router {
        Router::new()
            .route("/iam/{id}/did.json", get(tenant))
            .route("/.well-known/did.json", get(root))
            .with_state(Arc::new(self.clone()))
    }
}
async fn resolve(
    State(vdr): State<Vdr>,
    OriginalUri(uri): OriginalUri,
    Path(decoded): Path<String>,
) -> Result<Json<Value>> {
    // Go's content path parameter preserves %3A inside did:web ports.
    // Also accept an entirely URL-encoded parameter from generic clients.
    let raw = uri.path().rsplit('/').next().unwrap_or_default();
    let did = if raw.starts_with("did:") && !raw.contains("%25") {
        raw
    } else {
        &decoded
    };
    let r = vdr
        .resolve(did, None)
        .await
        .map_err(|e| e.at("ResolveDID"))?;
    Ok(Json(serde_json::to_value(r.as_ref())?))
}
async fn create(State(vdr): State<Vdr>, body: Bytes) -> Result<Json<Value>> {
    let request = if body.is_empty() {
        json!({})
    } else {
        strict_json(&body)?
    };
    if !request.is_object()
        || request.get("subject").is_some_and(|s| !s.is_string())
        || request.get("keys").is_some_and(|k| {
            !k.is_object()
                || ["assertionKey", "encryptionKey"]
                    .iter()
                    .any(|name| k.get(name).is_some_and(|v| !v.is_boolean()))
        })
    {
        return Err(Error::invalid("invalid subject options").at("CreateSubject"));
    }
    // A web DID always has a signing key. Upstream skips its encryption flag.
    let (subject, doc) = vdr
        .create(request["subject"].as_str())
        .await
        .map_err(|e| e.at("CreateSubject"))?;
    Ok(Json(json!({"subject":subject,"documents":[doc]})))
}
async fn list(State(vdr): State<Vdr>) -> Result<Json<Value>> {
    Ok(Json(vdr.subjects().await?))
}
async fn dids(State(vdr): State<Vdr>, Path(subject): Path<String>) -> Result<Json<Value>> {
    Ok(Json(json!([vdr
        .subject_did(&subject)
        .await
        .map_err(|e| e.at("SubjectDIDs"))?])))
}
async fn deactivate(State(vdr): State<Vdr>, Path(subject): Path<String>) -> Result<StatusCode> {
    vdr.deactivate(&subject)
        .await
        .map_err(|e| e.at("Deactivate"))?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct Filter {
    r#type: Option<String>,
    #[serde(rename = "endpointType")]
    endpoint: Option<String>,
}
async fn services(
    State(vdr): State<Vdr>,
    Path(subject): Path<String>,
    Query(q): Query<Filter>,
) -> Result<Json<Value>> {
    let r = vdr.local(&vdr.subject_did(&subject).await?).await?;
    let found = values(&r.document["service"])
        .iter()
        .filter(|s| {
            let endpoint = match &s["serviceEndpoint"] {
                Value::String(_) => "string",
                Value::Object(_) => "object",
                Value::Array(_) => "array",
                _ => "",
            };
            q.r#type.as_deref().is_some_and(|kind| s["type"] == kind)
                && q.endpoint.as_deref().is_none_or(|e| endpoint == e)
        })
        .collect::<Vec<_>>();
    // v6.2.23 returns null with no type filter or no results.
    Ok(Json(if found.is_empty() {
        Value::Null
    } else {
        json!(found)
    }))
}
async fn create_service(
    State(vdr): State<Vdr>,
    Path(subject): Path<String>,
    JsonBody(req): JsonBody,
) -> Result<Json<Value>> {
    let s = vdr
        .change_service(&subject, None, Some(req))
        .await
        .map_err(|e| e.at("CreateService"))?;
    Ok(Json(json!([s])))
}
async fn update_service(
    State(vdr): State<Vdr>,
    Path((subject, id)): Path<(String, String)>,
    JsonBody(req): JsonBody,
) -> Result<Json<Value>> {
    let s = vdr
        .change_service(&subject, Some(&id), Some(req))
        .await
        .map_err(|e| e.at("UpdateService"))?;
    Ok(Json(json!([s])))
}
async fn delete_service(
    State(vdr): State<Vdr>,
    Path((subject, id)): Path<(String, String)>,
) -> Result<StatusCode> {
    vdr.change_service(&subject, Some(&id), None)
        .await
        .map_err(|e| e.at("DeleteService"))?;
    Ok(StatusCode::NO_CONTENT)
}
async fn add_method(
    State(vdr): State<Vdr>,
    Path(subject): Path<String>,
    body: Bytes,
) -> Result<Json<Value>> {
    let request = if body.is_empty() {
        Value::Null
    } else {
        strict_json(&body)?
    };
    if ["assertionKey", "encryptionKey"]
        .iter()
        .any(|key| request.get(key).is_some_and(|v| !v.is_boolean()))
    {
        return Err(
            Error::invalid("invalid verification method options").at("AddVerificationMethod")
        );
    }
    if request["encryptionKey"] == true {
        return Err(Error::invalid(
            "could not update DID documents: key agreement not supported for did:web",
        )
        .at("AddVerificationMethod"));
    }
    if request["assertionKey"] != true {
        return Err(Error::invalid("at least one key must be created").at("AddVerificationMethod"));
    }
    let method = vdr
        .add_method(&subject)
        .await
        .map_err(|e| e.at("AddVerificationMethod"))?;
    Ok(Json(json!([method])))
}
async fn tenant(State(vdr): State<Arc<Vdr>>, Path(id): Path<String>) -> Response {
    let did = format!("{}:iam:{id}", vdr.root_did());
    hosted(&vdr, &did).await
}
async fn root(State(vdr): State<Arc<Vdr>>) -> Response {
    hosted(&vdr, vdr.root_did()).await
}
async fn hosted(vdr: &Vdr, did: &str) -> Response {
    let response = match vdr.public_document(did).await {
        Ok(Some(document)) => {
            ([(header::CONTENT_TYPE, "application/json")], document).into_response()
        }
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    ([(header::CACHE_CONTROL, "max-age=300")], response).into_response()
}
async fn encrypt_jwe(State(vdr): State<Vdr>, JsonBody(mut body): JsonBody) -> Result<String> {
    let header = body
        .get_mut("headers")
        .map(Value::take)
        .ok_or_else(|| Error::invalid("missing headers"))?;
    if !header.is_object() || header.get("kid").is_some() {
        return Err(Error::invalid("missing headers or forbidden kid"));
    }
    let payload = zeroize::Zeroizing::new(
        STANDARD
            .decode(field(&body, "payload")?)
            .map_err(|_| Error::invalid("invalid payload"))?,
    );
    let recipient = field(&body, "receiver")?;
    let kid = if recipient.contains('#') {
        recipient.to_owned()
    } else {
        let r = vdr
            .resolve(recipient, None)
            .await
            .map_err(|_| Error::invalid("invalid receiver"))?;
        let reference = values(&r.document["keyAgreement"])
            .first()
            .and_then(|v| v.as_str().or_else(|| v["id"].as_str()))
            .ok_or_else(|| Error::invalid("key agreement method not found"))?;
        if reference.starts_with('#') {
            format!("{recipient}{reference}")
        } else if reference
            .split_once('#')
            .is_some_and(|(controller, _)| controller == recipient)
        {
            reference.to_owned()
        } else {
            return Err(Error::invalid("foreign key agreement method"));
        }
    };
    let key = vdr
        .key(&kid, "keyAgreement", None)
        .await
        .map_err(|_| Error::invalid("invalid receiver"))?;
    encrypt(&key, &kid, header, &payload)
}
