use super::{Auth, CACHE_MARGIN, OAuth, OAuthResult, TOKEN_TTL, sealed::Sealed};
use axum::{
    Json,
    body::Bytes,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use nuts_core::{Error, Result, field, now, random_token, sha256};
use nuts_crypto::{Dpop, ProofTarget, strict_json};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::sync::Arc;
use url::form_urlencoded;
use zeroize::Zeroizing;

const ISSUED: &str = "iam.server";

pub(super) struct Token {
    expires: i64,
    standard: Bytes,
    extended: Bytes,
}
impl Token {
    fn new(expires: i64, standard: String, extended: String) -> Self {
        // The encoder reserves enough space to escape every character in a
        // presentation. Retain only the bytes charged to the cache weight.
        let body = |s: String| Bytes::from(s.into_bytes().into_boxed_slice());
        Self {
            expires,
            standard: body(standard),
            extended: body(extended),
        }
    }

    pub fn weight(&self) -> u32 {
        (self.standard.len() + self.extended.len() + 256)
            .try_into()
            .unwrap_or(u32::MAX)
    }
}
/// An authenticated, fulfilled presentation exchange, retained for extended
/// introspection. Ordinary resource servers only receive projected claims.
#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Evidence {
    pub fields: Value,
    pub definitions: Value,
    pub submissions: Value,
    pub vps: Vec<Value>,
}
impl Evidence {
    pub fn organization(
        definitions: Value,
        submission: Value,
        vps: Vec<Value>,
        fields: Value,
    ) -> Result<Self> {
        let key = field(&submission, "definition_id")?.to_owned();
        Ok(Self {
            fields,
            definitions,
            submissions: json!({key:submission}),
            vps,
        })
    }
}
fn reserved(name: &str) -> bool {
    matches!(
        name,
        "active"
            | "aud"
            | "iss"
            | "sub"
            | "exp"
            | "iat"
            | "nbf"
            | "client_id"
            | "scope"
            | "cnf"
            | "vps"
            | "presentation_definitions"
            | "presentation_submissions"
            | "token_type"
            | "jti"
    )
}

impl Auth {
    pub(super) async fn issue(
        &self,
        issuer: &str,
        client: &str,
        scope: &str,
        evidence: Evidence,
        jkt: Option<&str>,
    ) -> Result<Value> {
        let time = now();
        let expires = time + TOKEN_TTL;
        let mut standard = json!({"active":true,"iss":issuer,"client_id":client,"iat":time,"exp":expires,"scope":scope});
        let mut response = json!({"access_token":random_token(),"token_type":"Bearer","expires_in":TOKEN_TTL,"scope":scope});
        if let Some(jkt) = jkt {
            standard["cnf"] = json!({"jkt":jkt});
            response["token_type"] = "DPoP".into();
            // The token endpoint sees the public key only. The client attaches
            // its own local key reference when returning the internal response.
            response["dpop_kid"] = "".into();
        }
        let mut extended = standard.clone();
        extended["presentation_definitions"] = evidence.definitions;
        extended["presentation_submissions"] = evidence.submissions;
        extended["vps"] = Value::Array(evidence.vps);
        let Value::Object(fields) = evidence.fields else {
            return Err(Error::internal());
        };
        for (k, v) in fields {
            if reserved(&k) {
                return Err(Error::invalid("reserved claim in presentation definition"));
            }
            standard[k] = v;
        }
        let token = field(&response, "access_token")?;
        let ordinary = serde_json::to_string(&standard)?;
        let full = nuts_core::wire_json(&extended)?;
        if !self
            .save_sealed(ISSUED, token, &(expires, &ordinary, &full), expires)
            .await?
        {
            return Err(Error::internal());
        }
        self.0
            .issued
            .insert(sha256(token), Arc::new(Token::new(expires, ordinary, full)));
        Ok(response)
    }
    /// RFC 7662 response for a protected internal caller. Cache hits hash the
    /// token into a fixed-size stack key and return a shared immutable body.
    /// Extended results contain the original signed presentations.
    pub async fn introspect(&self, token: &str, extended: bool) -> Result<Bytes> {
        let inactive = Bytes::from_static(br#"{"active":false}"#);
        if token.len() != 43
            || !token
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
        {
            return Ok(inactive);
        }
        let hash = sha256(token);
        let record = if let Some(t) = self.0.issued.get(&hash) {
            t
        } else {
            let Some(record) = self.0.db.session::<Sealed>(ISSUED, token).await? else {
                return Ok(inactive);
            };
            let (expires, regular, full): (i64, String, String) = record.open(ISSUED, token)?;
            let t = Arc::new(Token::new(expires, regular, full));
            self.0.issued.insert(hash, t.clone());
            t
        };
        if record.expires <= now() {
            return Ok(inactive);
        }
        Ok(if extended {
            record.extended.clone()
        } else {
            record.standard.clone()
        })
    }
    pub(super) async fn proof(
        &self,
        headers: &HeaderMap,
        endpoint: &str,
    ) -> OAuthResult<Option<String>> {
        let mut values = headers.get_all("dpop").iter();
        let Some(value) = values.next() else {
            return Ok(None);
        };
        let invalid = || OAuth::new("invalid_dpop_proof", "DPoP header is invalid");
        if values.next().is_some() {
            return Err(invalid());
        }
        let proof = value.to_str().map_err(|_| invalid())?;
        let jkt = Dpop::verify(
            &self.0.db,
            proof,
            ProofTarget::new("POST", endpoint),
            self.0.skew,
        )
        .await
        .map_err(|_| invalid())?;
        Ok(Some(jkt))
    }
}

#[test]
fn cached_bodies_drop_encoder_spare_capacity() {
    let mut extended = String::with_capacity(65_536);
    extended.push_str(r#"{"vps":["example"]}"#);
    let token = Token::new(1, "{}".into(), extended);
    let bytes = Vec::<u8>::from(token.extended);
    assert_eq!(bytes, br#"{"vps":["example"]}"#);
    assert_eq!(bytes.capacity(), bytes.len());
}
async fn answer(a: Auth, headers: HeaderMap, body: Bytes, extended: bool) -> Result<Response> {
    if headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        != Some("application/x-www-form-urlencoded")
    {
        return Err(Error::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Content-Type MUST be set to application/x-www-form-urlencoded",
        ));
    }
    let mut tokens = form_urlencoded::parse(&body).filter_map(|(k, v)| (k == "token").then_some(v));
    let input = tokens.next().unwrap_or_default();
    if tokens.next().is_some() {
        return Err(Error::invalid("duplicate token"));
    }
    let bytes = a.introspect(&input, extended).await?;
    Ok((
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        bytes,
    )
        .into_response())
}
pub(super) async fn introspect(
    State(a): State<Auth>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response> {
    answer(a, headers, body, false).await
}
pub(super) async fn extended(
    State(a): State<Auth>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response> {
    answer(a, headers, body, true).await
}

pub(super) async fn create_proof(
    State(a): State<Auth>,
    Path(kid): Path<String>,
    body: Bytes,
) -> Result<Json<Value>> {
    let request = strict_json(&body)?;
    let mut target = ProofTarget::new(field(&request, "htm")?, field(&request, "htu")?);
    target.access_token = Some(field(&request, "token")?);
    let key = a.0.keys.get(&kid).await?;
    let proof = Dpop::issue(&key, target)?;
    Ok(Json(json!({"dpop":proof})))
}
pub(super) async fn validate_proof(State(a): State<Auth>, body: Bytes) -> Result<Json<Value>> {
    let request = strict_json(&body)?;
    let valid = async {
        let proof = field(&request, "dpop_proof")?;
        // The v6 Nginx module sends Host + URI without a scheme. Its
        // protected origin is HTTPS. Keep an explicit scheme and port bound.
        let url = field(&request, "url")?;
        let absolute;
        let url = if url.contains("://") {
            url
        } else {
            absolute = format!("https://{}", url.strip_prefix("//").unwrap_or(url));
            &absolute
        };
        let mut target = ProofTarget::new(field(&request, "method")?, url);
        target.thumbprint = Some(field(&request, "thumbprint")?);
        target.access_token = Some(field(&request, "token")?);
        Dpop::verify(&a.0.db, proof, target, a.0.skew).await
    }
    .await;
    match valid {
        Ok(_) => Ok(Json(json!({"valid":true}))),
        Err(e) if e.status.is_server_error() => Err(e),
        Err(e) => Ok(Json(json!({"valid":false,"reason":e.detail}))),
    }
}

pub(super) struct Received {
    token: Zeroizing<String>,
    scope: String,
    kid: Option<String>,
    expires: i64,
}
impl Received {
    pub fn parse(token: &Value, scope: &str, kid: Option<String>) -> Result<Self> {
        let raw = field(token, "access_token")?;
        let kind = field(token, "token_type")?;
        let ttl = token
            .get("expires_in")
            .map_or(Some(TOKEN_TTL), Value::as_i64)
            .filter(|t| (1..=86400).contains(t))
            .ok_or_else(|| Error::upstream("invalid token lifetime"))?;
        if raw.len() > 8192
            || !raw.bytes().all(|b| b.is_ascii_graphic())
            || !kind.eq_ignore_ascii_case(if kid.is_some() { "DPoP" } else { "Bearer" })
            || token.get("scope").is_some_and(|s| s != scope)
        {
            return Err(Error::upstream("invalid token response"));
        }
        Ok(Self {
            token: Zeroizing::new(raw.into()),
            scope: scope.into(),
            kid,
            expires: now() + ttl,
        })
    }
    pub fn reusable(&self) -> bool {
        self.expires > now() + CACHE_MARGIN
    }
    pub fn response(&self) -> Value {
        let mut response = json!({"access_token":self.token.as_str(),"token_type":"Bearer","scope":self.scope,
            "expires_at":self.expires,"expires_in":self.expires-now()});
        if let Some(kid) = &self.kid {
            response["token_type"] = "DPoP".into();
            response["dpop_kid"] = kid.as_str().into();
        }
        response
    }
}
