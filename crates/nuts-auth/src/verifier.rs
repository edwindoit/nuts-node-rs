//! The authorization server requests the organization wallet first, then
//! the user wallet when the policy requires both. State is tenant bound.
use super::{
    Auth, OAuth, OAuthResult,
    access::Evidence,
    form,
    jar::{SELF_ISSUED, Verified, query},
    policy::Policy,
    sealed::Sealed,
    service::{parse_vps, sender_matches},
    string_param,
    user::{FLOW_TTL, browser_enabled},
};
use axum::{
    Json,
    body::Bytes,
    extract::{Path, State},
    http::HeaderMap,
};
use nuts_core::{digest, field, now, random_token, secret_eq, unb64};
use nuts_crypto::strict_json;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Serialize, Deserialize)]
struct Exchange {
    subject: String,
    client: String,
    client_state: String,
    redirect: String,
    challenge: String,
    scope: String,
    owner: String,
    nonce: String,
    organization: Option<String>,
    evidence: Evidence,
}
const PENDING: &str = "iam.verifier";
const CODES: &str = "iam.code";
fn stale() -> OAuth {
    OAuth::invalid("invalid or expired session")
}
fn invalid_submission() -> OAuth {
    OAuth::invalid("invalid presentation submission")
}

impl Auth {
    async fn challenge(
        &self,
        state: &str,
        session: &Exchange,
        provider: &Value,
    ) -> OAuthResult<String> {
        let own = self.issuer(&session.subject);
        let definition = query(
            &format!("{own}/presentation_definition"),
            &[
                ("scope", &session.scope),
                ("wallet_owner_type", &session.owner),
            ],
        )?;
        let params = json!({"response_type":"vp_token","client_id_scheme":"entity_id",
            "response_mode":"direct_post","response_uri":format!("{own}/response"),
            "client_metadata_uri":format!("{own}/oauth-client"),"presentation_definition_uri":definition,
            "nonce":session.nonce,"state":state});
        if session.owner == "user" {
            let mobile = json!({"issuer":SELF_ISSUED,"authorization_endpoint":"openid4vp:","client_id_schemes_supported":["entity_id"]});
            self.create_request(&session.subject, &mobile, params).await
        } else {
            self.create_request(&session.subject, provider, params)
                .await
        }
    }

    pub(super) async fn begin_exchange(
        &self,
        subject: &str,
        request: Verified,
    ) -> OAuthResult<String> {
        let params = request.params;
        let client = string_param(&params, "client_id")?;
        let redirect = string_param(&params, "redirect_uri")?;
        self.endpoint(client, redirect)?;
        if redirect != format!("{client}/callback") {
            return Err(OAuth::invalid("invalid redirect_uri parameter"));
        }
        let challenge = field(&params, "code_challenge")?;
        if params["code_challenge_method"] != "S256" || unb64(challenge)?.len() != 32 {
            return Err(OAuth::invalid("invalid S256 code challenge"));
        }
        let scope = string_param(&params, "scope")?;
        let policy = self.0.policies.resolve(&self.0.http, scope).await?;
        let owner = if policy.raw.get("organization").is_some() {
            "organization"
        } else {
            "user"
        };
        let session = Exchange {
            subject: subject.into(),
            client: client.into(),
            client_state: string_param(&params, "state")?.into(),
            redirect: redirect.into(),
            challenge: challenge.into(),
            scope: scope.into(),
            owner: owner.into(),
            nonce: random_token(),
            organization: None,
            evidence: Evidence {
                fields: json!({}),
                definitions: policy.raw.clone(),
                submissions: json!({}),
                vps: vec![],
            },
        };
        let state = random_token();
        if !self
            .save_sealed(PENDING, &state, &session, now() + FLOW_TTL)
            .await?
        {
            return Err(OAuth::server());
        }
        self.challenge(&state, &session, &request.provider).await
    }

    async fn accept_presentation(&self, session: &mut Exchange, params: &Value) -> OAuthResult<()> {
        let policy =
            Policy::parse(session.evidence.definitions.clone()).map_err(|_| OAuth::server())?;
        let def = policy.definition(&session.owner)?;
        let entries = parse_vps(field(params, "vp_token")?)?;
        let submission = strict_json(field(params, "presentation_submission")?.as_bytes())?;
        let audience = self.issuer(&session.subject);
        let mut proofs = Vec::with_capacity(entries.len());
        let t = now();
        for entry in &entries {
            let vp = self
                .0
                .vcr
                .verify_presentation(entry, t)
                .await
                .map_err(|_| OAuth::invalid("presentation verification failed"))?;
            vp.check_binding(&session.nonce, &audience)
                .map_err(|_| OAuth::invalid("invalid nonce or audience"))?;
            if vp.created < t - FLOW_TTL - self.0.skew
                || vp.created > t + self.0.skew
                || vp.expires.is_none_or(|expires| {
                    expires <= t - self.0.skew || expires > vp.created + super::TOKEN_TTL + 1
                })
            {
                return Err(OAuth::invalid("presentation outside validity window"));
            }
            if session.owner == "organization" {
                if !sender_matches(&vp.holder, &session.client) {
                    return Err(OAuth::invalid("unexpected organization holder"));
                }
                session.organization = Some(vp.holder.clone());
            } else if let Some(org) = &session.organization
                && vp
                    .credentials
                    .iter()
                    .any(|c| c.kind == "NutsEmployeeCredential" && &c.issuer != org)
            {
                return Err(OAuth::invalid(
                    "employee issuer does not match organization",
                ));
            }
            proofs.push(vp);
        }
        let selected = def
            .validate_envelope(&proofs, &submission)
            .map_err(|_| invalid_submission())?;
        let fields = session
            .evidence
            .fields
            .as_object_mut()
            .ok_or_else(OAuth::server)?;
        for (k, v) in selected.fields {
            if fields.insert(k, v).is_some() {
                return Err(invalid_submission());
            }
        }
        if session.evidence.submissions.get(&def.id).is_some() {
            return Err(invalid_submission());
        }
        session.evidence.submissions[&def.id] = submission;
        session.evidence.vps.extend(entries);
        Ok(())
    }

    async fn respond(&self, subject: &str, params: &Value) -> OAuthResult<String> {
        let state = field(params, "state").map_err(|_| OAuth::invalid("missing state"))?;
        let old = self
            .0
            .db
            .session::<Sealed>(PENDING, state)
            .await?
            .ok_or_else(stale)?;
        let mut next: Exchange = old.open(PENDING, state)?;
        if next.subject != subject {
            return Err(stale());
        }
        if params.get("error").is_some() {
            if !self.0.db.transition(PENDING, state, &old, None).await? {
                return Err(stale());
            }
            return Ok(query(
                &next.redirect,
                &[("state", &next.client_state), ("error", "access_denied")],
            )?);
        }
        self.accept_presentation(&mut next, params).await?;
        if next.owner == "organization" && next.evidence.definitions.get("user").is_some() {
            next.owner = "user".into();
            next.nonce = random_token();
            if !self
                .0
                .db
                .transition(
                    PENDING,
                    state,
                    &old,
                    Some(&Sealed::new(PENDING, state, &next)?),
                )
                .await?
            {
                return Err(stale());
            }
            return self.challenge(state, &next, &Value::Null).await;
        }
        let code = random_token();
        let grant = Sealed::new(CODES, &code, &next)?;
        if !self
            .0
            .db
            .rotate(
                (PENDING, state, &old),
                (CODES, &code, &grant),
                now() + FLOW_TTL,
            )
            .await?
        {
            return Err(stale());
        }
        Ok(query(
            &next.redirect,
            &[("code", &code), ("state", &next.client_state)],
        )?)
    }
    pub(super) async fn authorization_code(
        &self,
        subject: &str,
        headers: &HeaderMap,
        params: &Value,
    ) -> OAuthResult<Value> {
        let code = field(params, "code")?;
        let invalid = || OAuth::new("invalid_grant", "invalid authorization code");
        let s = self
            .take_sealed::<Exchange>(CODES, code)
            .await?
            .filter(|s| s.subject == subject)
            .ok_or_else(invalid)?;
        let verifier = field(params, "code_verifier")?;
        if !(43..=128).contains(&verifier.len())
            || !verifier
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.' | b'~'))
            || !secret_eq(&digest(verifier), &s.challenge)
            || params["client_id"] != s.client
            || params
                .get("redirect_uri")
                .is_some_and(|s2| s2 != &s.redirect)
        {
            return Err(invalid());
        }
        let issuer = self.issuer(subject);
        let jkt = self.proof(headers, &format!("{issuer}/token")).await?;
        self.issue(&issuer, &s.client, &s.scope, s.evidence, jkt.as_deref())
            .await
            .map_err(|_| OAuth::server())
    }
}
pub(super) async fn response(
    State(a): State<Auth>,
    Path(subject): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> OAuthResult<Json<Value>> {
    browser_enabled(&a)?;
    let params = form(&headers, &body)?;
    if params.get("state").is_none() {
        return Err(OAuth::invalid("missing state"));
    }
    if a.0.strict {
        a.subject(&subject).await.map_err(|_| stale())?;
    }
    let target = a.respond(&subject, &params).await?;
    Ok(Json(json!({"redirect_uri":target})))
}
