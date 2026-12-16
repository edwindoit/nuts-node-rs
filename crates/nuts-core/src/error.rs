use axum::{
    Json,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use serde_json::json;
use std::borrow::Cow;

pub type Result<T> = std::result::Result<T, Error>;

/// Public diagnostics must be independent of secret data, raw URLs and SQL errors.
#[derive(Clone, Debug, thiserror::Error)]
#[error("{detail}")]
pub struct Error {
    pub status: StatusCode,
    pub detail: Cow<'static, str>,
    pub operation: Option<&'static str>,
    revoked: bool,
}

impl Error {
    pub fn new(status: StatusCode, detail: impl Into<Cow<'static, str>>) -> Self {
        Self {
            status,
            detail: detail.into(),
            operation: None,
            revoked: false,
        }
    }
    /// Only authenticated, affirmative revocation evidence sets this flag.
    /// A timeout or unsupported list is never grounds to erase a record.
    pub fn credential_revoked() -> Self {
        Self {
            revoked: true,
            ..Self::invalid("credential is revoked")
        }
    }
    pub fn is_revoked(&self) -> bool {
        self.revoked
    }
    pub fn invalid(msg: impl Into<Cow<'static, str>>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, msg)
    }
    /// Missing required query fields are rejected before the protocol handler.
    pub fn required_query(name: &'static str) -> Self {
        Self::invalid(format!(
            "Invalid format for parameter {name}: query parameter '{name}' is required"
        ))
        .at("Operation")
    }
    pub fn missing(msg: impl Into<Cow<'static, str>>) -> Self {
        Self::new(StatusCode::NOT_FOUND, msg)
    }
    pub fn conflict(msg: impl Into<Cow<'static, str>>) -> Self {
        Self::new(StatusCode::CONFLICT, msg)
    }
    pub fn precondition(msg: impl Into<Cow<'static, str>>) -> Self {
        Self::new(StatusCode::PRECONDITION_FAILED, msg)
    }
    pub fn upstream(msg: impl Into<Cow<'static, str>>) -> Self {
        Self::new(StatusCode::BAD_GATEWAY, msg)
    }
    pub fn forbidden(msg: impl Into<Cow<'static, str>>) -> Self {
        Self::new(StatusCode::FORBIDDEN, msg)
    }
    pub fn internal() -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "An error occurred while processing the request",
        )
    }
    pub fn at(mut self, name: &'static str) -> Self {
        self.operation = Some(name);
        self
    }
}

impl From<sqlx::Error> for Error {
    fn from(err: sqlx::Error) -> Self {
        match err {
            sqlx::Error::RowNotFound => Self::missing("record not found"),
            sqlx::Error::Database(ref e) if e.is_unique_violation() => {
                Self::conflict("record already exists")
            }
            e => {
                tracing::error!(kind=?std::mem::discriminant(&e),code=?e.as_database_error().and_then(|d| d.code()),"database operation failed");
                Self::internal()
            }
        }
    }
}
impl From<std::io::Error> for Error {
    fn from(err: std::io::Error) -> Self {
        tracing::error!(kind=?err.kind(),"I/O operation failed");
        Self::internal()
    }
}
impl From<serde_json::Error> for Error {
    fn from(_: serde_json::Error) -> Self {
        Self::invalid("invalid JSON")
    }
}
impl From<url::ParseError> for Error {
    fn from(_: url::ParseError) -> Self {
        Self::invalid("invalid URL")
    }
}
impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let title = self
            .operation
            .map(|v| format!("{v} failed"))
            .unwrap_or_else(|| {
                self.status
                    .canonical_reason()
                    .unwrap_or("Request failed")
                    .to_owned()
            });
        (
            self.status,
            [(header::CONTENT_TYPE, "application/problem+json")],
            Json(json!({"title":title,"status":self.status.as_u16(),"detail":self.detail})),
        )
            .into_response()
    }
}
