#![forbid(unsafe_code)]
//! Native subject management and DID resolution at the pinned v6 contract.
mod api;
mod local;
mod methods;
mod service;
mod x509;

pub use methods::{did_web, web_url};
use moka::{future::Cache, policy::Expiry};
use nuts_core::{Config, Error, Outbound, Result, field, timestamp, values};
use nuts_crypto::{Compact, KeyStore, PrivateKey, PublicKey, strict_json};
use nuts_pki::Pki;
use nuts_storage::Store;
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
pub use x509::validate_x509_assertions;

const DID_CONTEXT: &str = "https://www.w3.org/ns/did/v1";
const JWS_CONTEXT: &str = "https://w3c-ccg.github.io/lds-jws2020/contexts/lds-jws2020-v1.json";
const RELATIONS: [&str; 4] = [
    "assertionMethod",
    "authentication",
    "capabilityDelegation",
    "capabilityInvocation",
];

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Resolution {
    pub document: Value,
    pub document_metadata: Value,
    #[serde(skip)]
    ttl: Duration,
    #[serde(skip)]
    weight: u32,
}
impl Resolution {
    fn new(document: Value) -> Self {
        Self {
            document,
            document_metadata: json!({"created":"0001-01-01T00:00:00Z","hash":"0".repeat(64),"txs":null,"deactivated":false}),
            ttl: Duration::ZERO,
            weight: 0,
        }
    }
    fn local(document: Value, created: i64, updated: i64) -> Result<Self> {
        if values(&document["verificationMethod"]).is_empty() {
            return Err(Error::conflict("the DID document has been deactivated"));
        }
        let mut r = Self::new(document);
        r.document_metadata["created"] = timestamp(created)?.into();
        r.document_metadata["updated"] = timestamp(updated)?.into();
        Ok(r)
    }
}
struct DidExpiry;
impl Expiry<String, Arc<Resolution>> for DidExpiry {
    fn expire_after_create(&self, _: &String, v: &Arc<Resolution>, _: Instant) -> Option<Duration> {
        Some(v.ttl)
    }
}
#[derive(Clone)]
pub struct Vdr {
    db: Store,
    pub keys: KeyStore,
    pki: Pki,
    http: Outbound,
    root: String,
    cache: Cache<String, Arc<Resolution>>,
}
pub struct Signer {
    pub did: String,
    pub kid: String,
    pub key: Arc<PrivateKey>,
}
impl Vdr {
    pub fn new(cfg: &Config, db: Store, keys: KeyStore, pki: Pki, http: Outbound) -> Result<Self> {
        let cache = Cache::builder()
            .max_capacity(cfg.integer("http.cache.maxbytes"))
            .weigher(|k: &String, v: &Arc<Resolution>| {
                v.weight.saturating_add(k.len() as u32 + 256)
            })
            .expire_after(DidExpiry)
            .build();
        Ok(Self {
            db,
            keys,
            pki,
            http,
            root: did_web(cfg.url())?,
            cache,
        })
    }
    pub fn pki(&self) -> &Pki {
        &self.pki
    }
    pub fn root_did(&self) -> &str {
        &self.root
    }
    pub async fn resolve(&self, did: &str, header: Option<&Value>) -> Result<Arc<Resolution>> {
        let invalid = || Error::invalid("invalid DID");
        if did.len() > 8192
            || !did.is_ascii()
            || did
                .bytes()
                .any(|c| c.is_ascii_control() || matches!(c, b'#' | b'?' | b' '))
        {
            return Err(invalid());
        }
        let (method, id) = did
            .strip_prefix("did:")
            .and_then(|s| s.split_once(':'))
            .filter(|(_, id)| !id.is_empty())
            .ok_or_else(invalid)?;
        let document = match method {
            "web" => {
                if did == self.root
                    || did
                        .strip_prefix(&self.root)
                        .is_some_and(|s| s.starts_with(':'))
                {
                    return Ok(Arc::new(self.local(did).await?));
                }
                return self
                    .cache
                    .try_get_with_by_ref(did, self.fetch_web(did))
                    .await
                    .map_err(|e| (*e).clone());
            }
            "key" => methods::key(did, id)?,
            "jwk" => methods::jwk(did, id)?,
            "x509" => {
                x509::document(
                    did,
                    id,
                    header.ok_or_else(|| Error::invalid("no x5c header found"))?,
                    &self.pki,
                )
                .await?
            }
            _ => return Err(Error::invalid("DID method not supported")),
        };
        Ok(Arc::new(Resolution::new(document)))
    }
    async fn fetch_web(&self, did: &str) -> Result<Arc<Resolution>> {
        let mut url = web_url(did)?;
        if url.path() == "/" {
            url.set_path("/.well-known/did.json")
        } else {
            url.path_segments_mut()
                .map_err(|_| Error::invalid("invalid did:web path"))?
                .push("did.json");
        }
        let request = self
            .http
            .request(reqwest::Method::GET, url.as_str())?
            .timeout(Duration::from_secs(5));
        let reply = self.http.send(request).await?.success()?;
        let mime = reply
            .headers
            .get("content-type")
            .and_then(|h| h.to_str().ok())
            .and_then(|v| v.split(';').next())
            .unwrap_or_default()
            .trim();
        if !matches!(
            mime,
            "application/did+ld+json" | "application/did+json" | "application/json"
        ) || reply.body.len() > 1024 * 1024
        {
            return Err(Error::invalid("did:web invalid content type or size"));
        }
        let document = strict_json(&reply.body)?;
        if document["id"] != did {
            return Err(Error::invalid("did:web document ID mismatch"));
        }
        for vm in values(&document["verificationMethod"]) {
            if let Some(key) = vm.get("publicKeyJwk") {
                PublicKey::from_jwk(key)?;
            }
        }
        let mut r = Resolution::new(document);
        r.weight = reply.body.len() as u32;
        let directives = reply
            .headers
            .get("cache-control")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        for part in directives.split(',').map(str::trim) {
            if matches!(part, "no-store" | "no-cache" | "private") {
                r.ttl = Duration::ZERO;
                break;
            }
            if let Some(age) = part
                .strip_prefix("max-age=")
                .and_then(|v| v.parse::<u64>().ok())
            {
                r.ttl = Duration::from_secs(age.min(300))
            }
        }
        Ok(Arc::new(r))
    }
    pub async fn signer(&self, did: &str) -> Result<Signer> {
        let r = self.local(did).await?;
        let kid = r.document["assertionMethod"]
            .as_array()
            .and_then(|a| a.last())
            .and_then(Value::as_str)
            .ok_or_else(|| Error::invalid("missing assertion method"))?;
        let key = self.keys.get(kid).await?;
        Ok(Signer {
            did: did.to_owned(),
            kid: kid.to_owned(),
            key,
        })
    }
    pub async fn key(
        &self,
        kid: &str,
        relation: &str,
        header: Option<&Value>,
    ) -> Result<PublicKey> {
        let (did, fragment) = kid
            .split_once('#')
            .filter(|(_, f)| !f.is_empty() && !f.contains('#'))
            .ok_or_else(|| Error::invalid("invalid verification method ID"))?;
        let resolution = self.resolve(did, header).await?;
        let doc = &resolution.document;
        let matches = |id: &str| id == kid || id.strip_prefix('#') == Some(fragment);
        let mut references = values(&doc[relation])
            .iter()
            .filter(|r| r.as_str().or_else(|| r["id"].as_str()).is_some_and(matches));
        let reference = references
            .next()
            .ok_or_else(|| Error::invalid("key not authorized for proof purpose"))?;
        if references.next().is_some() {
            return Err(Error::invalid("ambiguous verification relationship"));
        }
        let mut methods = values(&doc["verificationMethod"])
            .iter()
            .filter(|vm| vm["id"].as_str().is_some_and(matches));
        let vm = if reference.is_object() {
            reference
        } else {
            methods
                .next()
                .ok_or_else(|| Error::missing("verification method missing"))?
        };
        if methods.next().is_some() || vm["controller"] != did {
            return Err(Error::invalid("ambiguous or foreign verification method"));
        }
        let jwk = &vm["publicKeyJwk"];
        if relation == "keyAgreement" {
            if jwk.get("use").is_some_and(|v| v != "enc")
                || jwk.get("key_ops").is_some_and(|v| {
                    v.as_array().is_none_or(|ops| {
                        !ops.iter().any(|op| {
                            matches!(
                                op.as_str(),
                                Some("deriveKey" | "deriveBits" | "encrypt" | "wrapKey")
                            )
                        })
                    })
                })
            {
                return Err(Error::invalid("not a key agreement key"));
            }
            PublicKey::from_jwk(jwk)
        } else {
            PublicKey::verification_jwk(jwk, header.and_then(|h| h["alg"].as_str()))
        }
    }
    /// Resolve the protected key by its declared purpose. Never use an
    /// embedded JWK in place of the issuer's authorized signing key.
    pub async fn verify_jwt(&self, token: &str, relation: &str) -> Result<(String, Value)> {
        let jws = Compact::parse(token)?;
        let kid = jws.kid()?;
        let key = self.key(kid, relation, Some(jws.header())).await?;
        let claims = jws.claims(&key)?;
        let controller = kid
            .split_once('#')
            .ok_or_else(|| Error::invalid("invalid kid"))?
            .0;
        if field(&claims, "iss")? != controller {
            return Err(Error::invalid("JWT issuer does not control signing key"));
        }
        Ok((controller.to_string(), claims))
    }
}

fn verification_method(did: &str, fragment: &str, key: &PublicKey) -> Value {
    json!({"controller":did,"id":format!("{did}#{fragment}"),"type":"JsonWebKey2020","publicKeyJwk":key.jwk()})
}
fn add_key(doc: &mut Value, method: Value, relations: &[&str]) -> Result<()> {
    let id = field(&method, "id")?.to_owned();
    for rel in relations {
        if doc[*rel].is_null() {
            doc[*rel] = json!([])
        }
        doc[*rel]
            .as_array_mut()
            .ok_or_else(Error::internal)?
            .push(json!(id));
    }
    if doc["verificationMethod"].is_null() {
        doc["verificationMethod"] = json!([])
    }
    doc["verificationMethod"]
        .as_array_mut()
        .ok_or_else(Error::internal)?
        .push(method);
    Ok(())
}
