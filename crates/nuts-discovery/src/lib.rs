#![forbid(unsafe_code)]
//! Discovery services, publisher registrations and delta replication.
mod api;
mod client;
mod store;

use nuts_core::{Config, Error, Outbound, Result, field, now, values};
use nuts_crypto::strict_json;
use nuts_storage::Store;
use nuts_vcr::{Presentation, Vcr, pe};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use tokio::{
    fs,
    sync::{Mutex, Semaphore},
};
use url::Url;

const RETRACTION: &str = "RetractedVerifiablePresentation";
const REGISTRATION: &str = "DiscoveryRegistrationCredential";
const MAX_VP: usize = 64 * 1024;
const MAX_DELTA: usize = 10 * 1024 * 1024;

#[derive(Clone)]
pub struct Discovery(Arc<Inner>);
struct Inner {
    base: String,
    services: BTreeMap<String, Service>,
    interval: Duration,
    db: Store,
    vcr: Vcr,
    http: Outbound,
    verify_slots: Semaphore,
    sync_slots: Semaphore,
    publish_slots: Semaphore,
}
struct Service {
    id: String,
    endpoint: Url,
    spec: Value,
    max_lifetime: i64,
    methods: Vec<String>,
    definition: pe::Definition,
    served: bool,
    polling: Mutex<()>,
}

#[derive(Serialize, Deserialize)]
struct Delta {
    seed: String,
    timestamp: i64,
    entries: BTreeMap<i64, String>,
}

struct Registration {
    vp: Presentation,
    expires: i64,
    retract: Option<String>,
    fields: Value,
    parameters: Value,
}

fn invalid() -> Error {
    Error::invalid("invalid discovery presentation")
}

impl Service {
    fn parse(http: &Outbound, spec: Value) -> Result<Self> {
        let id = field(&spec, "id")?.to_owned();
        if id.len() > 200 || id.contains(['/', '#', '?']) {
            return Err(Error::invalid("invalid discovery service ID"));
        }
        let endpoint = http.validate(field(&spec, "endpoint")?)?;
        let max_lifetime = spec["presentation_max_validity"]
            .as_i64()
            .filter(|n| (1..=i32::MAX as i64).contains(n))
            .ok_or_else(|| Error::invalid("invalid discovery presentation lifetime"))?;
        let definition = pe::Definition::parse(&spec["presentation_definition"])?;
        let methods: Vec<String> = match spec.get("did_methods") {
            None => vec![],
            Some(m) => serde_json::from_value(m.clone())?,
        };
        if methods.iter().any(|m| {
            m.is_empty()
                || !m
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        }) {
            return Err(Error::invalid("invalid discovery DID method"));
        }
        Ok(Self {
            id,
            endpoint,
            spec,
            max_lifetime,
            methods,
            definition,
            served: false,
            polling: Mutex::new(()),
        })
    }
    fn accepts(&self, did: &str) -> bool {
        self.methods.is_empty()
            || did
                .split(':')
                .nth(1)
                .is_some_and(|m| self.methods.iter().any(|s| s == m))
    }
    fn inspect(&self, vp: Presentation, at: i64) -> Result<Registration> {
        let expires = vp.expires.ok_or_else(invalid)?;
        if vp.format() != "jwt_vp"
            || vp.id.len() > 415
            || vp.holder.len() > 370
            || !vp.audiences.contains(&self.id)
            || !self.accepts(&vp.holder)
            || expires <= at
            || expires > at + self.max_lifetime
            || vp
                .credentials
                .iter()
                .any(|c| c.expires.is_some_and(|e| e < expires))
        {
            return Err(invalid());
        }
        self.definition.validate_format(&vp)?;
        let mut parameters = json!({});
        let mut fields = json!({});
        let mut retract = None;
        if values(&vp.document["type"]).iter().any(|v| v == RETRACTION) {
            let target = field(&vp.claims, "retract_jti")?;
            if !vp.credentials.is_empty() || target == vp.id || target.len() > 415 {
                return Err(invalid());
            }
            retract = Some(target.to_owned());
        } else {
            if vp.claims.get("retract_jti").is_some() {
                return Err(invalid());
            }
            let selection = self.definition.select(&vp.credentials)?;
            if selection.indices.len() != vp.credentials.len() {
                return Err(invalid());
            }
            fields = serde_json::to_value(selection.fields)?;
            for c in &vp.credentials {
                if c.kind == REGISTRATION {
                    parameters = c.subject_data().clone();
                    parameters.as_object_mut().ok_or_else(invalid)?.remove("id");
                }
            }
        }
        Ok(Registration {
            vp,
            expires,
            retract,
            fields,
            parameters,
        })
    }
}

impl Discovery {
    pub async fn new(config: &Config, db: Store, vcr: Vcr, http: Outbound) -> Result<Self> {
        let directory = config.get("discovery.definitions.directory");
        let mut services = BTreeMap::new();
        if !directory.is_empty() {
            match fs::read_dir(directory).await {
                Err(e)
                    if directory == "./config/discovery"
                        && e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
                Ok(mut files) => {
                    while let Some(file) = files.next_entry().await? {
                        if file.path().extension().is_none_or(|e| e != "json")
                            || file.file_type().await?.is_dir()
                        {
                            continue;
                        }
                        let data = fs::read(file.path()).await?;
                        if data.len() > nuts_core::BODY_LIMIT {
                            return Err(Error::invalid("discovery definition too large"));
                        }
                        let service = Service::parse(&http, strict_json(&data)?)?;
                        if services.insert(service.id.clone(), service).is_some() {
                            return Err(Error::invalid("duplicate discovery service ID"));
                        }
                    }
                }
            }
        }
        for id in config.list("discovery.server.ids") {
            services
                .get_mut(id)
                .ok_or_else(|| Error::invalid("missing discovery service definition"))?
                .served = true;
        }
        for id in services.keys() {
            sqlx::query("INSERT INTO discovery_service(id,last_lamport_timestamp,seed) VALUES($1,0,'') ON CONFLICT(id) DO NOTHING")
                .bind(id).execute(db.pool()).await?;
        }
        Ok(Self(Arc::new(Inner {
            base: config.url().into(),
            services,
            interval: config.duration("discovery.client.refreshinterval")?,
            db,
            vcr,
            http,
            verify_slots: Semaphore::new(16),
            sync_slots: Semaphore::new(4),
            publish_slots: Semaphore::new(8),
        })))
    }
    fn service(&self, id: &str) -> Result<&Service> {
        self.0
            .services
            .get(id)
            .ok_or_else(|| Error::missing("service not found"))
    }
    async fn verify(&self, s: &Service, raw: Value) -> Result<Registration> {
        if raw.as_str().is_none_or(|v| v.len() > MAX_VP) {
            return Err(invalid());
        }
        let _permit = self
            .0
            .verify_slots
            .acquire()
            .await
            .map_err(|_| Error::internal())?;
        let vp = self
            .0
            .vcr
            .verify_presentation(&raw, now())
            .await
            .map_err(|e| if e.is_revoked() { e } else { invalid() })?;
        s.inspect(vp, now())
    }
    async fn register(&self, s: &Service, raw: Value) -> Result<()> {
        if s.served {
            let record = self.verify(s, raw).await?;
            self.store_server(s, record).await
        } else {
            self.publish(s, &raw).await
        }
    }
}

#[cfg(test)]
mod tests;
