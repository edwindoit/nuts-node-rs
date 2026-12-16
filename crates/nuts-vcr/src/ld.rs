//! JSON Web Signature 2020. Inputs are expanded with the pinned contexts,
//! then canonical N-Quads are hashed separately for the proof and document.
//! The RDF processor has no network access. Only the async loader can fetch
//! an explicitly allowed document, through the guarded HTTP transport.
use json_ld::{
    Iri, IriBuf, JsonLdProcessor, LoadError, Loader, Options, RemoteDocument, expansion,
};
use nuts_core::{Config, Error, Outbound, Result, field, values};
use nuts_crypto::{Compact, strict_json};
use nuts_vdr::{Signer, Vdr};
use rdf_types::{Quad, generator::Blank};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use ssi_rdf::{
    LexicalQuad,
    urdna2015::{BlankNodeComponents, normalize as urdna},
};
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};
use tokio::sync::Semaphore;

pub const VC: &str = "https://www.w3.org/2018/credentials/v1";
pub const NUTS: &str = "https://nuts.nl/credentials/v1";
pub const JWS: &str = "https://w3c-ccg.github.io/lds-jws2020/contexts/lds-jws2020-v1.json";
pub const STATUS: &str = "https://w3id.org/vc/status-list/2021/v1";
pub const PROOF: &str = "JsonWebSignature2020";

const DEFAULTS: [(&str, &[u8]); 6] = [
    (VC, include_bytes!("../contexts/w3c-credentials-v1.ldjson")),
    (NUTS, include_bytes!("../contexts/nuts.ldjson")),
    (
        "https://nuts.nl/credentials/2024",
        include_bytes!("../contexts/nuts-2024.ldjson"),
    ),
    (JWS, include_bytes!("../contexts/lds-jws2020-v1.ldjson")),
    (
        STATUS,
        include_bytes!("../contexts/w3c-statuslist2021.ldjson"),
    ),
    (
        "https://schema.org",
        include_bytes!("../contexts/schema-org-v13.ldjson"),
    ),
];
struct Context {
    data: json_ld::syntax::Value,
    terms: Value,
}
impl Context {
    fn new(data: Vec<u8>) -> Result<Arc<Self>> {
        if data.len() > 512 * 1024 {
            return Err(invalid());
        }
        let mut doc = strict_json(&data)?;
        let terms = doc.get_mut("@context").ok_or_else(invalid)?.take();
        if !terms.is_object() && !terms.is_array() {
            return Err(invalid());
        }
        Ok(Arc::new(Self {
            data: serde_json::from_slice(&data)?,
            terms,
        }))
    }
}
type Documents = HashMap<String, Arc<Context>>;
fn invalid() -> Error {
    Error::invalid("invalid or unprotected JSON-LD data")
}
fn embedded() -> Result<Documents> {
    DEFAULTS
        .iter()
        .map(|(url, bytes)| Ok((url.to_string(), Context::new(bytes.to_vec())?)))
        .collect()
}
#[derive(Clone)]
pub struct Contexts {
    documents: Arc<Documents>,
    allowed: Arc<HashSet<String>>,
    remote: moka::future::Cache<String, Arc<Context>>,
    http: Outbound,
    work: Arc<Semaphore>,
}
impl Contexts {
    pub async fn load(cfg: &Config, http: Outbound) -> Result<Self> {
        let mut documents = embedded()?;
        for entry in cfg.list("jsonld.contexts.localmapping") {
            let (url, path) = entry.split_once('=').ok_or_else(invalid)?;
            if documents.contains_key(url) {
                return Err(Error::invalid("built-in contexts are immutable"));
            }
            let bytes = tokio::fs::read(path).await?;
            documents.insert(url.to_owned(), Context::new(bytes)?);
        }
        Ok(Self {
            documents: Arc::new(documents),
            allowed: Arc::new(
                cfg.list("jsonld.contexts.remoteallowlist")
                    .map(String::from)
                    .collect(),
            ),
            remote: moka::future::Cache::new(32),
            http,
            work: Arc::new(Semaphore::new(
                std::thread::available_parallelism().map_or(2, |n| n.get().clamp(2, 8)),
            )),
        })
    }
    async fn documents(&self, document: &Value) -> Result<Arc<Documents>> {
        let mut urls = HashSet::new();
        collect_urls(document, 0, &mut urls)?;
        let mut documents = self.documents.clone();
        for url in urls {
            if documents.contains_key(url) {
                continue;
            }
            if !self.allowed.contains(url) {
                return Err(Error::invalid("JSON-LD context is not allowed"));
            }
            let context = self
                .remote
                .try_get_with_by_ref(url, async {
                    Context::new(self.http.get(url).await?.success()?.body.to_vec())
                })
                .await
                .map_err(|e| (*e).clone())?;
            Arc::make_mut(&mut documents).insert(url.to_owned(), context);
        }
        Ok(documents)
    }
    pub async fn validate_terms(&self, document: &Value) -> Result<()> {
        let documents = self.documents(document).await?;
        check_terms(document, &documents, &[], 0)
    }
    pub(crate) async fn registry_terms(
        &self,
        document: &Value,
        query: bool,
    ) -> Result<crate::registry::Terms> {
        let docs = self.documents(document).await?;
        let permit = self
            .work
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| Error::internal())?;
        let mut input = document.clone();
        tokio::task::spawn_blocking(move || {
            let _guard = permit;
            // Relative identifiers would otherwise turn "*" into a path
            // under the context's @base, or be dropped during expansion.
            let wildcard = query.then(|| format!("urn:uuid:{}", uuid::Uuid::new_v4()));
            if let Some(marker) = wildcard.as_deref() {
                mask_wildcards(&mut input, marker);
            }
            let doc: RemoteDocument =
                RemoteDocument::new(None, None, serde_json::from_value(input)?);
            let loader = Offline(&docs, std::cell::Cell::new(0));
            let expanded = futures::executor::block_on(doc.expand_using(&loader, strict_options()))
                .map_err(|_| invalid())?;
            crate::registry::Terms::expand(&expanded, wildcard.as_deref())
        })
        .await
        .map_err(|_| invalid())?
    }
    async fn digest(&self, doc: &Value, proof: &Value) -> Result<[u8; 64]> {
        let documents = self.documents(doc).await?;
        let permit = self
            .work
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| Error::internal())?;
        let doc = doc.clone();
        let proof = proof.clone();
        tokio::task::spawn_blocking(move || {
            let _guard = permit;
            let mut proof = proof;
            let options = proof.as_object_mut().ok_or_else(invalid)?;
            options.remove("jws");
            options.remove("type");
            proof["@type"] = PROOF.into();
            proof["@context"] = json!([JWS]);
            check_terms(&doc, &documents, &[], 0)?;
            let mut hash = [0; 64];
            hash[..32].copy_from_slice(&Sha256::digest(normalize(&proof, &documents)?));
            hash[32..].copy_from_slice(&Sha256::digest(normalize(&doc, &documents)?));
            Ok(hash)
        })
        .await
        .map_err(|_| invalid())?
    }
    pub async fn sign(
        &self,
        mut document: Value,
        signer: &Signer,
        mut proof: Value,
    ) -> Result<Value> {
        if !document.is_object() || !proof.is_object() || document.get("proof").is_some() {
            return Err(invalid());
        }
        proof["type"] = PROOF.into();
        proof["verificationMethod"] = signer.kid.as_str().into();
        if proof.get("proofPurpose").is_none() {
            proof["proofPurpose"] = "assertionMethod".into()
        }
        let contexts = document["@context"].as_array_mut().ok_or_else(invalid)?;
        if !contexts.iter().any(|c| c == JWS) {
            contexts.push(JWS.into())
        }
        validate_proof(&proof)?;
        let data = self.digest(&document, &proof).await?;
        let header = json!({"kid":signer.kid,"b64":false,"crit":["b64"]});
        proof["jws"] = signer.key.jws(header, &data, true)?.into();
        document["proof"] = proof;
        Ok(document)
    }
    pub async fn verify(&self, vdr: &Vdr, document: &Value, credential: bool) -> Result<String> {
        let [proof] = values(&document["proof"]) else {
            return Err(Error::invalid("expected one linked data proof"));
        };
        validate_proof(proof)?;
        let purpose = field(proof, "proofPurpose")?;
        if credential && purpose != "assertionMethod" {
            return Err(Error::invalid("incorrect credential proof purpose"));
        }
        let kid = field(proof, "verificationMethod")?;
        let controller = kid.split_once('#').ok_or_else(invalid)?.0;
        if credential && document["issuer"] != controller {
            return Err(Error::invalid("issuer does not control proof key"));
        }
        let jws = Compact::parse_iam(field(proof, "jws")?)?;
        if jws.header()["b64"] != false || jws.header().get("kid").is_some_and(|id| id != kid) {
            return Err(invalid());
        }
        let key = vdr.key(kid, purpose, Some(jws.header())).await?;
        let mut unsigned = document.clone();
        unsigned
            .as_object_mut()
            .ok_or_else(invalid)?
            .remove("proof");
        let data = self.digest(&unsigned, proof).await?;
        jws.verify_detached(&key, &data)?;
        Ok(controller.to_string())
    }
}
fn validate_proof(proof: &Value) -> Result<()> {
    if proof["type"] != PROOF
        || !matches!(
            field(proof, "proofPurpose")?,
            "assertionMethod" | "authentication"
        )
    {
        return Err(Error::invalid("unsupported proof type or purpose"));
    }
    field(proof, "created")?;
    for (name, value) in proof.as_object().ok_or_else(invalid)? {
        if !matches!(
            name.as_str(),
            "type"
                | "proofPurpose"
                | "created"
                | "expires"
                | "verificationMethod"
                | "domain"
                | "nonce"
                | "challenge"
                | "jws"
        ) || !value.is_string()
        {
            return Err(invalid());
        }
    }
    Ok(())
}
fn collect_urls<'a>(v: &'a Value, depth: u8, urls: &mut HashSet<&'a str>) -> Result<()> {
    if depth > 32 || urls.len() > 16 {
        return Err(invalid());
    }
    match v {
        Value::Array(a) => {
            for item in a {
                collect_urls(item, depth + 1, urls)?
            }
        }
        Value::Object(o) => {
            for (k, v) in o {
                if k == "@context" {
                    let ids = values(v);
                    if ids.len() > 16 || ids.is_empty() {
                        return Err(invalid());
                    }
                    for id in ids {
                        urls.insert(id.as_str().ok_or_else(invalid)?);
                    }
                } else {
                    collect_urls(v, depth + 1, urls)?
                }
            }
        }
        _ => (),
    }
    Ok(())
}
fn term<'a>(terms: &[&'a Value], key: &str) -> Option<&'a Value> {
    terms.iter().rev().find_map(|t| t.get(key))
}
/// Expansion can silently drop unknown JSON properties. Refuse them before
/// signing and verification, including inside the subject of a credential.
// The Go wallet generates a relative UUID for an employee assertion. Its
// normalizer retains only the subject's schema.org data. Constrain every
// other value to the known profile and never use this ID as an identity.
pub(crate) fn go_employee(doc: &Value) -> bool {
    doc.get("proof").is_none()
        && doc.as_object().is_some_and(|o| o.len() == 6)
        && doc["@context"] == json!([VC, NUTS])
        && doc["type"] == json!(["VerifiableCredential", "NutsEmployeeCredential"])
        && doc["id"]
            .as_str()
            .is_some_and(|s| s.len() == 36 && uuid::Uuid::parse_str(s).is_ok())
        && doc["issuer"].is_string()
        && doc["issuer"] == doc["credentialSubject"]["id"]
        && doc["issuanceDate"].is_string()
}
fn check_terms<'a>(
    doc: &'a Value,
    documents: &'a Documents,
    parents: &[&'a Value],
    depth: u8,
) -> Result<()> {
    if depth > 32 {
        return Err(invalid());
    }
    let Some(map) = doc.as_object() else {
        return Ok(());
    };
    let mut contexts = parents.to_vec();
    for url in values(&doc["@context"]) {
        let terms = &documents
            .get(url.as_str().ok_or_else(invalid)?)
            .ok_or_else(invalid)?
            .terms;
        contexts.extend(values(terms));
    }
    let mut child_contexts = contexts.clone();
    for kind in values(&doc["type"]) {
        let name = kind.as_str().ok_or_else(invalid)?;
        if let Some(context) = term(&contexts, name).and_then(|v| v.get("@context")) {
            contexts.extend(values(context));
            if context["@propagate"] == true {
                child_contexts.extend(values(context))
            }
        } else if term(&contexts, name).is_none()
            && term(&contexts, "@vocab").is_none()
            && !name.contains(':')
        {
            return Err(invalid());
        }
    }
    for (key, value) in map {
        if key == "@context" {
            continue;
        }
        let def = term(&contexts, key);
        if key.starts_with('@')
            || key.is_empty()
            || value.is_null()
            || def.is_some_and(Value::is_null)
            || (def.is_none() && !key.contains(':') && term(&contexts, "@vocab").is_none())
        {
            return Err(invalid());
        }
        if def.is_some_and(|v| v["@type"] == "@json") {
            continue;
        }
        // An empty set emits no RDF statement. It must not satisfy a
        // JSONPath presence check if added after the signature was made.
        // The pinned authorization profile sends resources: [] for a
        // purpose with no resource grants. It is omitted from policy data.
        if value.as_array().is_some_and(Vec::is_empty)
            && !(key == "resources" && def.is_some_and(|v| v["@id"] == "nuts:resources"))
        {
            return Err(invalid());
        }
        let mut nested = child_contexts.clone();
        if let Some(sub) = def.and_then(|v| v.get("@context")) {
            nested.extend(values(sub))
        }
        for item in values(value) {
            if item.is_array() || item.is_null() {
                return Err(invalid());
            }
            if (key == "id" || def.is_some_and(|v| v["@type"] == "@id"))
                && item.as_str().is_some_and(|id| !id.contains(':'))
                && key != "verifiableCredential"
                && !(key == "id" && go_employee(doc))
            {
                return Err(invalid());
            }
            check_terms(item, documents, &nested, depth + 1)?;
        }
    }
    Ok(())
}
struct Offline<'a>(&'a Documents, std::cell::Cell<usize>);
impl Loader for Offline<'_> {
    async fn load(&self, url: &Iri) -> std::result::Result<RemoteDocument<IriBuf>, LoadError> {
        let count = self.1.get();
        self.1.set(count + 1);
        let doc = self
            .0
            .get(url.as_str())
            .filter(|_| count < 64)
            .ok_or_else(|| LoadError::new(url.to_owned(), invalid()))?;
        Ok(RemoteDocument::new(
            Some(url.to_owned()),
            None,
            doc.data.clone(),
        ))
    }
}
fn mask_wildcards(data: &mut Value, marker: &str) {
    match data {
        Value::String(s) if s == "*" => *s = marker.to_string(),
        Value::Object(map) => map.values_mut().for_each(|v| mask_wildcards(v, marker)),
        Value::Array(list) => list.iter_mut().for_each(|v| mask_wildcards(v, marker)),
        _ => {}
    }
}
fn strict_options() -> Options {
    Options {
        expansion_policy: expansion::Policy {
            invalid: expansion::Action::Reject,
            allow_undefined: false,
            ..Default::default()
        },
        ..Default::default()
    }
}
fn normalize(input: &Value, documents: &Documents) -> Result<String> {
    let doc: RemoteDocument =
        RemoteDocument::new(None, None, serde_json::from_value(input.clone())?);
    let options = strict_options();
    let loader = Offline(documents, std::cell::Cell::new(0));
    // No I/O is possible here. Run expansion and URDNA2015 on the bounded
    // blocking pool so large proof graphs cannot stall Tokio's I/O threads.
    let mut rdf = futures::executor::block_on(doc.to_rdf_using(Blank::new(), &loader, options))
        .map_err(|_| invalid())?;
    let mut quads = std::collections::BTreeSet::<LexicalQuad>::new();
    for (i, Quad(s, p, o, g)) in rdf.cloned_quads().enumerate() {
        if i >= 4096 {
            return Err(Error::invalid("JSON-LD dataset exceeds the quad limit"));
        }
        quads.insert(Quad(s, p.into_iri().ok_or_else(invalid)?, o, g));
    }
    if quads.is_empty() {
        return Err(invalid());
    }
    check_complexity(&quads)?;
    Ok(urdna(quads.iter().map(|q| q.as_lexical_quad_ref())).into_nquads())
}

/// A large number of edges is normal for an embedded proof graph. Only
/// collisions in the first-degree hash can trigger n-degree permutations.
/// Reject expensive ambiguous graphs before the normalizer allocates them.
fn check_complexity(quads: &std::collections::BTreeSet<LexicalQuad>) -> Result<()> {
    use ssi_rdf::urdna2015::{IdentifierIssuer, NormalizationState, hash_first_degree_quads};
    let limit = || Error::invalid("JSON-LD graph exceeds complexity limit");
    let mut state = NormalizationState {
        blank_node_to_quads: Default::default(),
        hash_to_blank_nodes: Default::default(),
        canonical_issuer: IdentifierIssuer::new("_:c14n".into()),
    };
    for q in quads {
        let r = q.as_lexical_quad_ref();
        for b in r.blank_node_components() {
            state.blank_node_to_quads.entry(b).or_default().push(r);
        }
    }
    let ids: Vec<_> = state.blank_node_to_quads.keys().copied().collect();
    if ids.len() > 256 {
        return Err(limit());
    }
    if ids.len() < 2 {
        return Ok(());
    }
    for b in ids {
        let h = hash_first_degree_quads(&mut state, b);
        state.hash_to_blank_nodes.entry(h).or_default().push(b);
    }
    let mut budget = 0;
    for ids in state.hash_to_blank_nodes.values().filter(|v| v.len() > 1) {
        for id in ids {
            for quad in &state.blank_node_to_quads[id] {
                budget += quad.blank_node_components().len().saturating_sub(1);
                if budget > 6 {
                    return Err(limit());
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn matches_pinned_json_gold_nquads() {
        let d = Arc::new(embedded().unwrap());
        let proof = json!({"@context":[JWS],"@type":PROOF,"created":"2026-01-01T00:00:00Z","proofPurpose":"assertionMethod","verificationMethod":"did:web:nuts.nl#1"});
        assert_eq!(
            normalize(&proof, &d).unwrap(),
            concat!(
                "_:c14n0 <http://purl.org/dc/terms/created> \"2026-01-01T00:00:00Z\"^^<http://www.w3.org/2001/XMLSchema#dateTime> .\n",
                "_:c14n0 <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <https://w3id.org/security#JsonWebSignature2020> .\n",
                "_:c14n0 <https://w3id.org/security#proofPurpose> <https://w3id.org/security#assertionMethod> .\n",
                "_:c14n0 <https://w3id.org/security#verificationMethod> <did:web:nuts.nl#1> .\n"
            )
        );
        let mut doc = json!({"@context":[VC,NUTS],"type":["NutsOrganizationCredential","VerifiableCredential"],"id":"did:web:nuts.nl#123","credentialSubject":{"id":"did:web:nuts.nl","organization":{"city":"ABC","name":"Caresoft"}}});
        check_terms(&doc, &d, &[], 0).unwrap();
        assert_eq!(
            normalize(&doc, &d).unwrap(),
            concat!(
                "<did:web:nuts.nl#123> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <https://nuts.nl/credentials/v1#NutsOrganizationCredential> .\n",
                "<did:web:nuts.nl#123> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <https://www.w3.org/2018/credentials#VerifiableCredential> .\n",
                "<did:web:nuts.nl#123> <https://www.w3.org/2018/credentials#credentialSubject> <did:web:nuts.nl> .\n",
                "<did:web:nuts.nl> <http://schema.org/organization> _:c14n0 .\n",
                "_:c14n0 <http://schema.org/city> \"ABC\" .\n",
                "_:c14n0 <http://schema.org/legalname> \"Caresoft\" .\n"
            )
        );
        doc["credentialSubject"]["https://example.org/role"] = json!([]);
        assert!(check_terms(&doc, &d, &[], 0).is_err());
        doc["credentialSubject"]
            .as_object_mut()
            .unwrap()
            .remove("https://example.org/role");
        doc["credentialSubject"]["organization"]["unsigned"] = true.into();
        assert!(check_terms(&doc, &d, &[], 0).is_err());
    }
}
