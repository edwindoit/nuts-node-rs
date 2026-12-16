//! Resolve v6 DID service references. Reuse documents during one lookup
//! and stop on cycles before making any more outbound requests.
use crate::{Resolution, Vdr};
use nuts_core::{Error, Result, field, values};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use url::form_urlencoded;

fn invalid() -> Error {
    Error::invalid("invalid DID service reference")
}

fn reference(endpoint: &str) -> Result<(&str, String)> {
    let (did, query) = endpoint
        .split_once("/serviceEndpoint?")
        .ok_or_else(invalid)?;
    if !did.starts_with("did:")
        || did.contains(['/', '#', '?'])
        || query.len() > 1024
        || query.contains('#')
    {
        return Err(invalid());
    }
    let mut params = form_urlencoded::parse(query.as_bytes());
    let (key, value) = params.next().ok_or_else(invalid)?;
    if key != "type" || value.is_empty() || params.next().is_some() {
        return Err(invalid());
    }
    Ok((did, value.into_owned()))
}

impl Vdr {
    /// Resolve a string endpoint as in vdr/resolver/service.go. The caller
    /// validates the final URL against the specific transport policy.
    pub async fn service_url(&self, did: &str, kind: &str) -> Result<Option<String>> {
        let mut visited = HashSet::new();
        let mut docs = HashMap::<String, Arc<Resolution>>::new();
        let mut target = did.to_string();
        let mut kind = kind.to_string();
        for _ in 0..5 {
            if !visited.insert((target.clone(), kind.clone())) {
                return Err(invalid());
            }
            let doc = match docs.get(&target) {
                Some(r) => r.clone(),
                None => {
                    let r = self.resolve(&target, None).await?;
                    docs.insert(target.clone(), r.clone());
                    r
                }
            };
            let mut candidates = values(&doc.document["service"])
                .iter()
                .filter(|s| s["type"] == kind);
            let Some(service) = candidates.next() else {
                return Ok(None);
            };
            if candidates.next().is_some() {
                return Err(Error::invalid("ambiguous service type"));
            }
            let value = field(service, "serviceEndpoint")?;
            if !value.starts_with("did:") {
                return Ok(Some(value.to_owned()));
            }
            let (next, name) = reference(value)?;
            target = next.to_owned();
            kind = name;
        }
        Err(Error::invalid("DID service reference depth exceeded"))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_reference_path_and_one_type() {
        let base = "did:web:example.com%3A8443:iam:foo";
        assert_eq!(
            reference(&format!("{base}/serviceEndpoint?type=shared%2Dnode")).unwrap(),
            (base, "shared-node".into())
        );
        for invalid in [
            "/?type=a",
            "/serviceEndpoint?type=",
            "/serviceEndpoint?type=A&type=B",
            "/serviceEndpoint?type=A&other=b",
            "/serviceEndpoint?type=A#b",
            "/other/serviceEndpoint?type=A",
        ] {
            assert!(reference(&format!("{base}{invalid}")).is_err());
        }
    }
}
