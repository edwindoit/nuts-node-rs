//! The upstream PDPBackend returns a wallet owner mapping for one scope.
//! An optional HTTP backend accepts the same mapping at the configured URL.
use crate::{OAuth, OAuthResult};
use nuts_core::{Config, Error, Outbound, Result};
use nuts_crypto::strict_json;
use nuts_vcr::pe::Definition;
use reqwest::{Method, StatusCode};
use serde_json::Value;
use std::{
    collections::{BTreeMap, HashSet},
    sync::Arc,
};
use tokio::fs;
use url::Url;

pub(super) struct Policy {
    pub raw: Value,
    definitions: BTreeMap<String, Definition>,
}
impl Policy {
    pub fn parse(raw: Value) -> Result<Self> {
        let mapping = raw.as_object().ok_or_else(invalid)?;
        let mut definitions = BTreeMap::new();
        let mut ids = HashSet::new();
        if mapping.is_empty() {
            return Err(invalid());
        }
        for (owner, pd) in mapping {
            if !matches!(owner.as_str(), "user" | "organization") {
                return Err(invalid());
            }
            let definition = Definition::parse(pd)?;
            if !ids.insert(definition.id.clone()) {
                return Err(invalid());
            }
            definitions.insert(owner.clone(), definition);
        }
        Ok(Self { raw, definitions })
    }
    pub fn definition(&self, owner: &str) -> OAuthResult<&Definition> {
        self.definitions.get(owner).ok_or_else(|| {
            OAuth::invalid(match owner {
                "user" => "no presentation definition found for 'user' wallet",
                "organization" => "no presentation definition found for 'organization' wallet",
                _ => "unknown wallet owner type",
            })
        })
    }
    pub fn required(&self, owner: &str) -> bool {
        self.definitions
            .get(owner)
            .is_some_and(Definition::required)
    }
}
fn invalid() -> Error {
    Error::invalid("invalid presentation policy")
}
pub(super) enum Policies {
    Local(BTreeMap<String, Arc<Policy>>),
    Remote(Url),
}
fn missing() -> OAuth {
    OAuth::new("invalid_scope", "not found")
}
impl Policies {
    pub async fn load(config: &Config, http: &Outbound) -> Result<Self> {
        if !config.get("policy.url").is_empty() {
            let url = http.validate(config.get("policy.url"))?;
            if url.query().is_some() {
                return Err(invalid());
            }
            return Ok(Self::Remote(url));
        }
        let directory = config.get("policy.directory");
        let mut policies = BTreeMap::new();
        if directory.is_empty() {
            return Ok(Self::Local(policies));
        }
        let mut files = match fs::read_dir(directory).await {
            Err(e)
                if directory == "./config/policy" && e.kind() == std::io::ErrorKind::NotFound =>
            {
                return Ok(Self::Local(policies));
            }
            r => r?,
        };
        while let Some(file) = files.next_entry().await? {
            if file.path().extension().is_none_or(|e| e != "json")
                || file.file_type().await?.is_dir()
            {
                continue;
            }
            if file.metadata().await?.len() > nuts_core::BODY_LIMIT as u64 {
                return Err(invalid());
            }
            let Value::Object(scopes) = strict_json(&fs::read(file.path()).await?)? else {
                return Err(invalid());
            };
            for (scope, policy) in scopes {
                if scope.is_empty()
                    || scope.len() > 4096
                    || policies
                        .insert(scope, Arc::new(Policy::parse(policy)?))
                        .is_some()
                {
                    return Err(Error::invalid("invalid or duplicate policy scope"));
                }
            }
        }
        Ok(Self::Local(policies))
    }
    pub async fn resolve(&self, http: &Outbound, scope: &str) -> OAuthResult<Arc<Policy>> {
        if scope.is_empty() || scope.len() > 4096 || scope.chars().any(char::is_control) {
            return Err(missing());
        }
        match self {
            Self::Local(policies) => policies.get(scope).cloned().ok_or_else(missing),
            Self::Remote(endpoint) => {
                let req = http
                    .request(Method::GET, endpoint.as_str())?
                    .query(&[("scope", scope)]);
                let reply = http.send(req).await.map_err(|_| OAuth::server())?;
                if reply.status == StatusCode::NOT_FOUND {
                    return Err(missing());
                }
                // A response containing valid JSON is not by itself a
                // policy decision. Reject redirects, partial responses and
                // ambiguous media types before parsing any definitions.
                let mut types = reply.headers.get_all(reqwest::header::CONTENT_TYPE).iter();
                let json = types
                    .next()
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.split(';').next())
                    .is_some_and(|s| s.trim().eq_ignore_ascii_case("application/json"));
                if reply.status != StatusCode::OK || !json || types.next().is_some() {
                    return Err(OAuth::server());
                }
                let policy = strict_json(&reply.body)
                    .and_then(Policy::parse)
                    .map_err(|_| OAuth::server())?;
                Ok(Arc::new(policy))
            }
        }
    }
}
