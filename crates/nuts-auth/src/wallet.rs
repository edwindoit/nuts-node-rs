//! OpenID4VP holder dispatch. The browser only carries the authorization
//! requests. Proofs travel directly to the verifier in a bounded POST.
use super::{
    Auth, OAuth, OAuthResult, TOKEN_TTL, form_data,
    jar::{SELF_ISSUED, Verified},
    string_param,
    user::{Wallet, browser_enabled, redirect},
};
use axum::{
    extract::{Path, RawQuery, State},
    http::HeaderMap,
    response::Response,
};
use nuts_core::{Error, Result, field};
use nuts_crypto::strict_json;
use nuts_vcr::{pe::Definition, raw_string};
use reqwest::Method;
use serde_json::Value;
use url::Url;

fn invalid() -> OAuth {
    OAuth::invalid("invalid verification request")
}
impl Auth {
    async fn parameter(
        &self,
        params: &Value,
        name: &str,
        origin: &str,
        wallet: &Wallet,
    ) -> Result<Value> {
        let uri = format!("{name}_uri");
        let bad = || Error::invalid("missing or ambiguous request parameter");
        match (params.get(name), params.get(&uri)) {
            (Some(Value::String(raw)), None) => strict_json(raw.as_bytes()),
            (Some(v), None) if v.is_object() => Ok(v.clone()),
            (None, Some(Value::String(endpoint))) => {
                let url = self.endpoint(origin, endpoint)?;
                if name == "presentation_definition" {
                    let query = form_data(url.query().unwrap_or("").as_bytes())?;
                    if query["scope"] != wallet.scope {
                        return Err(Error::invalid("presentation request scope mismatch"));
                    }
                }
                let reply = self.0.http.get(url.as_str()).await?.success()?;
                strict_json(&reply.body)
            }
            _ => Err(bad()),
        }
    }

    async fn wallet_exchange(
        &self,
        request: Verified,
        wallet: &Wallet,
        cookie: &str,
        user: bool,
    ) -> OAuthResult<String> {
        let params = request.params;
        let client = string_param(&params, "client_id")?;
        if client != wallet.verifier
            || params["response_type"] != "vp_token"
            || params["response_mode"] != "direct_post"
            || params["client_id_scheme"] != "entity_id"
        {
            return Err(invalid());
        }
        let endpoint = string_param(&params, "response_uri")?;
        self.endpoint(client, endpoint)?;
        let state = string_param(&params, "state")?;
        let nonce = string_param(&params, "nonce")?;
        let exchange = async {
            let meta = self
                .parameter(&params, "client_metadata", client, wallet)
                .await?;
            let spec = self
                .parameter(&params, "presentation_definition", client, wallet)
                .await?;
            let def = Definition::parse(&spec)?;
            let format = match def.vp_format()? {
                "jwt_vp" => "jwt_vp_json",
                other => other,
            };
            if meta["vp_formats"].get(format).is_none() {
                return Err(Error::invalid("no compatible VP format"));
            }
            if user {
                self.user_submission(cookie, wallet, &def, client, nonce)
                    .await
            } else {
                let did = self.subject(&wallet.subject).await?;
                self.submission(&did, &def, vec![], client, nonce, TOKEN_TTL)
                    .await
            }
        }
        .await;
        let req = self.0.http.request(Method::POST, endpoint)?;
        let req = match exchange {
            Ok((vp, submission)) => req.form(&[
                ("vp_token", raw_string(&vp)?),
                ("presentation_submission", submission.to_string()),
                ("state", state.to_owned()),
            ]),
            Err(_) => req.query(&[("state", state)]).form(&[
                ("error", "invalid_request"),
                ("error_description", "wallet could not fulfill requirements"),
                ("state", state),
            ]),
        };
        let res = self.0.http.send(req).await?.success()?;
        let result = strict_json(&res.body)?;
        let target = field(&result, "redirect_uri")?;
        if target.starts_with("openid4vp:") && !user {
            return Ok(target.into());
        }
        let callback = self.issuer(&wallet.subject);
        let url = self.endpoint(&callback, target)?;
        if url.path()
            != Url::parse(&format!("{callback}/callback"))
                .map_err(|_| invalid())?
                .path()
        {
            return Err(invalid());
        }
        Ok(target.into())
    }
    async fn authorize(
        &self,
        subject: &str,
        q: &Value,
        headers: &HeaderMap,
    ) -> OAuthResult<String> {
        self.subject(subject)
            .await
            .map_err(|_| OAuth::invalid("subject not found"))?;
        let own = self.issuer(subject);
        let request = self.verify_request(q, &own).await?;
        match field(&request.params, "response_type")? {
            "code" => self.begin_exchange(subject, request).await,
            "vp_token" => {
                let (cookie, wallet) = self.browser_wallet(headers, subject).await?;
                let mut target = self
                    .wallet_exchange(request, &wallet, &cookie, false)
                    .await?;
                if target.starts_with("openid4vp:") {
                    let url = Url::parse(&target).map_err(|_| invalid())?;
                    let params = form_data(url.query().ok_or_else(invalid)?.as_bytes())?;
                    let request = self.verify_request(&params, SELF_ISSUED).await?;
                    target = self
                        .wallet_exchange(request, &wallet, &cookie, true)
                        .await?;
                }
                Ok(target)
            }
            _ => Err(OAuth::new(
                "unsupported_response_type",
                "unsupported response type",
            )),
        }
    }
}
pub(super) async fn authorize(
    State(a): State<Auth>,
    Path(subject): Path<String>,
    RawQuery(raw): RawQuery,
    headers: HeaderMap,
) -> OAuthResult<Response> {
    browser_enabled(&a)?;
    let params = form_data(raw.as_deref().unwrap_or_default().as_bytes())?;
    redirect(&a.authorize(&subject, &params, &headers).await?)
}
