//! Browser entry and return path. The portal receives a session handle.
//! Access tokens are never put on a redirect URL.
use super::sealed::{Sealed, secret};
use super::{
    Auth, OAuth, OAuthResult, TOKEN_TTL, access::Received, form_data, jar::query, string_param,
    use_dpop,
};
use axum::{
    Json,
    body::Bytes,
    extract::{Path, RawQuery, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use nuts_core::{Error, Result, digest, field, now, random_token, timestamp};
use nuts_crypto::{Algorithm, PrivateKey, strict_json};
use nuts_vcr::pe::Definition;
use nuts_vdr::Signer;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::sync::Arc;
use url::Url;
use zeroize::{Zeroize, Zeroizing};

pub(super) const FLOW_TTL: i64 = 60;
const COOKIE: &str = "__Secure-SID";
const USER_TTL: i64 = 3600;
const RESULTS: &str = "iam.result";

#[derive(Serialize, Deserialize)]
struct Landing {
    subject: String,
    session: String,
    request: Value,
}
#[derive(Serialize, Deserialize)]
pub(super) struct Wallet {
    pub subject: String,
    pub verifier: String,
    pub scope: String,
    sealed_key: String,
    credential: Value,
}
#[derive(Serialize, Deserialize)]
pub(super) struct ClientState {
    pub subject: String,
    pub did: String,
    pub app: String,
    pub endpoint: String,
    pub verifier: String,
    pub flow: Flow,
}
impl Drop for ClientState {
    fn drop(&mut self) {
        self.verifier.zeroize();
        if let Flow::User { session, .. } = &mut self.flow {
            session.zeroize();
        }
    }
}
#[derive(Serialize, Deserialize)]
pub(super) enum Flow {
    User {
        session: String,
        scope: String,
        dpop: bool,
    },
    Credential {
        issuer: String,
        credential_endpoint: String,
    },
}

pub(super) fn redirect(target: &str) -> OAuthResult<Response> {
    let location = HeaderValue::from_str(target).map_err(|_| OAuth::server())?;
    Ok((
        StatusCode::FOUND,
        [
            (header::LOCATION, location),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (
                header::REFERRER_POLICY,
                HeaderValue::from_static("no-referrer"),
            ),
        ],
    )
        .into_response())
}
pub(super) fn app_callback(input: &str, strict: bool) -> Result<String> {
    let u = Url::parse(input)?;
    if !(u.scheme() == "https" || !strict && u.scheme() == "http")
        || u.host_str().is_none()
        || !u.username().is_empty()
        || u.password().is_some()
        || u.fragment().is_some()
        || input.chars().any(|c| c.is_control())
    {
        return Err(Error::invalid("invalid redirect_uri"));
    }
    Ok(input.to_owned())
}
#[derive(Serialize, Deserialize)]
enum Outcome {
    Pending,
    Ready(Sealed),
}
pub(super) fn browser_enabled(auth: &Auth) -> OAuthResult<()> {
    if auth.0.enabled {
        Ok(())
    } else {
        Err(OAuth::invalid("authorization endpoint is disabled"))
    }
}
pub(super) async fn request(
    State(a): State<Auth>,
    Path(subject): Path<String>,
    body: Bytes,
) -> Result<Json<Value>> {
    a.subject(&subject).await?;
    let request = strict_json(&body)?;
    let user = request
        .get("preauthorized_user")
        .ok_or_else(|| Error::invalid("missing preauthorized_user"))?;
    for name in ["id", "name", "role"] {
        string_param(user, name)
            .map_err(|_| Error::invalid(format!("missing preauthorized_user.{name}")))?;
    }
    app_callback(string_param(&request, "redirect_uri")?, a.0.strict)?;
    let server = string_param(&request, "authorization_server")?;
    a.0.http.validate(server)?;
    string_param(&request, "scope")?;
    use_dpop(&request)?;
    let session = random_token();
    let token = random_token();
    let local = a.issuer(&subject);
    let redirect = query(&format!("{local}/user"), &[("token", &token)])?;
    let landing = Landing {
        subject,
        session: session.clone(),
        request,
    };
    if !a
        .0
        .db
        .claim(RESULTS, &session, &Outcome::Pending, now() + TOKEN_TTL)
        .await?
        || !a
            .save_sealed("iam.landing", &token, &landing, now() + 5)
            .await?
    {
        return Err(Error::internal());
    }
    Ok(Json(json!({"redirect_uri":redirect,"session_id":session})))
}
pub(super) async fn retrieve(
    State(a): State<Auth>,
    Path(session): Path<String>,
) -> Result<Response> {
    let missing = || Error::missing("session not found").at("RetrieveAccessToken");
    let outcome =
        a.0.db
            .session::<Outcome>(RESULTS, &session)
            .await?
            .ok_or_else(missing)?;
    let result = match &outcome {
        Outcome::Pending => json!({"access_token":"","token_type":""}),
        Outcome::Ready(sealed) => {
            let value = sealed.open::<Value>(RESULTS, &session)?;
            if !a.0.db.transition(RESULTS, &session, &outcome, None).await? {
                return Err(missing());
            }
            value
        }
    };
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(result)).into_response())
}
fn wallet_signer(key: PrivateKey) -> Result<Signer> {
    let id = STANDARD_NO_PAD.encode(serde_json::to_vec(&key.public().jwk())?);
    let did = format!("did:jwk:{id}");
    Ok(Signer {
        kid: format!("{did}#0"),
        did,
        key: Arc::new(key),
    })
}
impl Auth {
    /// Only the browser has the random wrapping secret. SQL holds a hash for
    /// lookup and authenticated ciphertext bound to this subject.
    async fn provision(&self, landing: &Landing, did: &str, cookie: &str) -> Result<()> {
        let user = &landing.request["preauthorized_user"];
        let key = PrivateKey::generate(Algorithm::P256).await?;
        let sealed_key = key.wrapped(&*secret(cookie)?, &landing.subject)?;
        let wallet = wallet_signer(key)?;
        let issuer = self.0.vcr.vdr.signer(did).await?;
        let expiry = now() + USER_TTL;
        let credential=self.0.vcr.sign_template(&issuer,&json!({
            "format":"jwt_vc","type":"NutsEmployeeCredential","expirationDate":timestamp(expiry)?,
            "credentialSubject":{"id":wallet.did,"identifier":user["id"],"name":user["name"],"roleName":user["role"]}})).await?;
        let session = Wallet {
            subject: landing.subject.clone(),
            verifier: field(&landing.request, "authorization_server")?.to_owned(),
            scope: field(&landing.request, "scope")?.to_owned(),
            sealed_key,
            credential: credential.raw,
        };
        if !self
            .save_sealed("iam.wallet", cookie, &session, expiry)
            .await?
        {
            return Err(Error::internal());
        }
        Ok(())
    }
    pub(super) async fn browser_wallet(
        &self,
        headers: &HeaderMap,
        subject: &str,
    ) -> OAuthResult<(Zeroizing<String>, Wallet)> {
        let missing = || OAuth::invalid("no user session found");
        let mut values = headers
            .get_all(header::COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(';'))
            .filter_map(|v| v.trim().split_once('='))
            .filter_map(|(name, v)| (name == COOKIE).then_some(v));
        let cookie = values
            .next()
            .filter(|s| s.len() == 43)
            .ok_or_else(missing)?;
        if values.next().is_some() {
            return Err(missing());
        }
        let wallet = self
            .0
            .db
            .session::<Sealed>("iam.wallet", cookie)
            .await?
            .map(|w| w.open::<Wallet>("iam.wallet", cookie))
            .transpose()?
            .filter(|w| w.subject == subject)
            .ok_or_else(missing)?;
        Ok((Zeroizing::new(cookie.into()), wallet))
    }
    pub(super) async fn user_submission(
        &self,
        cookie: &str,
        wallet: &Wallet,
        def: &Definition,
        aud: &str,
        nonce: &str,
    ) -> Result<(Value, Value)> {
        let user = wallet_signer(PrivateKey::from_wrapped(
            &wallet.sealed_key,
            &*secret(cookie)?,
            &wallet.subject,
        )?)?;
        let cred = self
            .0
            .vcr
            .verify_credential(&wallet.credential, now())
            .await?;
        if cred.subject != user.did || cred.issuer != self.subject(&wallet.subject).await? {
            return Err(Error::invalid("invalid session credential"));
        }
        let candidates = [cred];
        let selection = def.select(&candidates)?;
        let submission = def.submission(&candidates, &selection)?;
        let selected = selection.credentials(&candidates)?;
        let vp=self.0.vcr.present_with(&user,&selected,&json!({"format":def.vp_format()?,"domain":aud,
            "includeHolder":true,"expires":timestamp(now()+TOKEN_TTL)?,"nonce":nonce,"challenge":nonce})).await?;
        Ok((vp, submission))
    }
    pub(super) async fn client_state(&self, client: &ClientState) -> Result<String> {
        let state = random_token();
        if !self
            .save_sealed("iam.client", &state, client, now() + FLOW_TTL)
            .await?
        {
            return Err(Error::internal());
        }
        Ok(state)
    }
}
pub(super) async fn landing(
    State(a): State<Auth>,
    Path(subject): Path<String>,
    RawQuery(raw): RawQuery,
) -> OAuthResult<Response> {
    browser_enabled(&a)?;
    let params = form_data(raw.as_deref().unwrap_or_default().as_bytes())?;
    let token = params["token"].as_str().unwrap_or("");
    let Some(landing) = a
        .take_sealed::<Landing>("iam.landing", token)
        .await?
        .filter(|l| l.subject == subject)
    else {
        return Ok(StatusCode::FORBIDDEN.into_response());
    };
    let request = &landing.request;
    let issuer = field(request, "authorization_server")?;
    let md = a.metadata(issuer).await?;
    let local = a.issuer(&subject);
    let did = a.subject(&subject).await?;
    let cookie = Zeroizing::new(random_token());
    a.provision(&landing, &did, &cookie).await?;
    let client = ClientState {
        subject: subject.clone(),
        did,
        app: field(request, "redirect_uri")?.into(),
        endpoint: field(&md, "token_endpoint")?.into(),
        verifier: random_token(),
        flow: Flow::User {
            session: landing.session,
            scope: field(request, "scope")?.into(),
            dpop: use_dpop(request)?,
        },
    };
    let state = a.client_state(&client).await?;
    let claims = json!({"response_type":"code","code_challenge":digest(&client.verifier),"code_challenge_method":"S256",
        "redirect_uri":format!("{local}/callback"),"state":state,"scope":request["scope"]});
    let target = a.create_request(&subject, &md, claims).await?;
    let mut res = redirect(&target)?;
    let path = Url::parse(&local).map_err(|_| OAuth::server())?;
    let cookie = format!(
        "{COOKIE}={}; Path={}; Max-Age={USER_TTL}; HttpOnly; Secure; SameSite=Strict",
        cookie.as_str(),
        path.path()
    );
    let mut val = HeaderValue::from_str(&cookie).map_err(|_| OAuth::server())?;
    val.set_sensitive(true);
    res.headers_mut().insert(header::SET_COOKIE, val);
    Ok(res)
}

impl Auth {
    async fn exchange_code(&self, client: &ClientState, code: &str) -> Result<()> {
        let own = self.issuer(&client.subject);
        let callback = format!("{own}/callback");
        let form = [
            ("client_id", own.as_str()),
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", callback.as_str()),
            ("code_verifier", client.verifier.as_str()),
        ];
        let bound = matches!(client.flow, Flow::User { dpop: true, .. });
        let (token, kid) = self
            .call_token(&client.did, &client.endpoint, &form, bound)
            .await?;
        match &client.flow {
            Flow::User { scope, session, .. } => {
                let mut result = Received::parse(&token, scope, kid)?.response();
                result
                    .as_object_mut()
                    .ok_or_else(Error::internal)?
                    .remove("expires_at");
                let outcome = Outcome::Ready(Sealed::new(RESULTS, session, &result)?);
                if !self
                    .0
                    .db
                    .transition(RESULTS, session, &Outcome::Pending, Some(&outcome))
                    .await?
                {
                    return Err(Error::invalid("unknown token session"));
                }
                Ok(())
            }
            Flow::Credential {
                issuer,
                credential_endpoint,
            } => {
                self.complete_issuance(&client.did, issuer, credential_endpoint, &token)
                    .await
            }
        }
    }
}
pub(super) async fn callback(
    State(a): State<Auth>,
    Path(subject): Path<String>,
    RawQuery(raw): RawQuery,
) -> OAuthResult<Response> {
    browser_enabled(&a)?;
    let params = form_data(raw.as_deref().unwrap_or_default().as_bytes())?;
    let state = field(&params, "state").map_err(|_| OAuth::invalid("missing state parameter"))?;
    let client = a
        .take_sealed::<ClientState>("iam.client", state)
        .await?
        .filter(|s| s.subject == subject)
        .ok_or_else(|| OAuth::invalid("invalid or expired state"))?;
    if client.did != a.subject(&subject).await? {
        return Err(OAuth::invalid("invalid session subject"));
    }
    if params.get("error").is_some() {
        return redirect(&query(&client.app, &[("error", "access_denied")])?);
    }
    let code = field(&params, "code").map_err(|_| OAuth::invalid("missing code parameter"))?;
    if a.exchange_code(&client, code).await.is_err() {
        return redirect(&query(
            &client.app,
            &[
                ("error", "server_error"),
                ("error_description", "code exchange failed"),
            ],
        )?);
    }
    redirect(&client.app)
}
