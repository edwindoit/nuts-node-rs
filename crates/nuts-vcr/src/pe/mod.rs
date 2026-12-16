//! Compiled DIF Presentation Exchange definitions. Reuse a definition on
//! each incoming request. Candidate selection borrows credential data.
mod descriptor;
mod path;
mod requirements;
use crate::{Credential, Presentation, ld};
use descriptor::{Descriptor, Formats};
use nuts_core::{Error, Result, field};
use nuts_crypto::Compact;
pub use path::Path;
use requirements::{Order, Requirement};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashSet};
use uuid::Uuid;

fn invalid() -> Error {
    Error::invalid("invalid presentation definition or submission")
}
fn unsatisfied() -> Error {
    Error::invalid("presentation definition has no matching credentials")
}
fn list<'a>(v: &'a Value, key: &str, max: usize) -> Result<&'a [Value]> {
    match v.get(key) {
        None => Ok(&[]),
        Some(Value::Array(a)) if a.len() <= max => Ok(a),
        _ => Err(invalid()),
    }
}
fn only(v: &Value, keys: &[&str]) -> Result<()> {
    if v.as_object()
        .is_none_or(|o| o.keys().any(|k| !keys.contains(&k.as_str())))
    {
        return Err(invalid());
    }
    Ok(())
}
#[derive(Clone)]
pub struct Definition {
    pub id: String,
    descriptors: Vec<Descriptor>,
    requirements: Vec<Requirement>,
    formats: Formats,
}
pub struct Selection {
    /// Ordered credential indexes into the supplied wallet.
    pub indices: Vec<usize>,
    /// Values named by the matched constraint fields.
    pub fields: BTreeMap<String, Value>,
    mapping: Vec<(usize, usize)>,
}
/// One untrusted policy may point many descriptors at the same large
/// credential or claim. Charge traversed nodes before cloning any subtree.
struct DisclosureBudget(usize);
impl DisclosureBudget {
    fn new() -> Self {
        Self(2 * nuts_core::BODY_LIMIT)
    }
    fn charge(&mut self, n: usize) -> Result<()> {
        self.0 = self
            .0
            .checked_sub(n)
            .ok_or_else(|| Error::invalid("presentation disclosure exceeds limit"))?;
        Ok(())
    }
    fn visit(&mut self, value: &Value) -> Result<()> {
        self.charge(std::mem::size_of::<Value>())?;
        match value {
            Value::String(s) => self.charge(s.len()),
            Value::Array(values) => values.iter().try_for_each(|v| self.visit(v)),
            Value::Object(obj) => obj.iter().try_for_each(|(k, v)| {
                self.charge(k.len() + std::mem::size_of::<String>())?;
                self.visit(v)
            }),
            _ => Ok(()),
        }
    }
}
impl Selection {
    pub fn credentials(&self, source: &[Credential]) -> Result<Vec<Credential>> {
        if self.indices.len() > 32 {
            return Err(Error::invalid("too many credentials to disclose"));
        }
        let mut budget = DisclosureBudget::new();
        self.indices
            .iter()
            .map(|&i| {
                let c = source.get(i).ok_or_else(invalid)?;
                budget.visit(&c.raw)?;
                budget.visit(&c.document)?;
                Ok(c.clone())
            })
            .collect()
    }
}
impl Definition {
    pub fn parse(doc: &Value) -> Result<Self> {
        only(
            doc,
            &[
                "id",
                "name",
                "purpose",
                "format",
                "input_descriptors",
                "submission_requirements",
                "frame",
            ],
        )?;
        let id = field(doc, "id")?.to_owned();
        if id.len() > 512 || !doc["input_descriptors"].is_array() || doc.get("frame").is_some() {
            return Err(invalid());
        }
        // Check the whole document *before* allocating any regex automata.
        // Applying only per-descriptor limits would allow thousands of
        // individually valid patterns to be compiled for one request.
        let inputs = list(doc, "input_descriptors", 64)?;
        let mut fields = 0usize;
        let mut paths = 0usize;
        let mut patterns = 0usize;
        for descriptor in inputs {
            for f in list(&descriptor["constraints"], "fields", 64)? {
                fields += 1;
                paths += list(f, "path", 16)?.len();
                patterns += usize::from(f["filter"].get("pattern").is_some());
                if fields > 256 || paths > 512 || patterns > 32 {
                    return Err(invalid());
                }
            }
        }
        let descriptors = inputs
            .iter()
            .map(Descriptor::parse)
            .collect::<Result<Vec<_>>>()?;
        let mut ids = HashSet::new();
        let mut names = HashSet::new();
        for d in &descriptors {
            if !ids.insert(&d.id) {
                return Err(invalid());
            }
            for name in d.fields.iter().filter_map(|f| f.id.as_ref()) {
                if !names.insert(name) {
                    return Err(Error::invalid("ambiguous constraint field ID"));
                }
            }
        }
        let mut budget = 128;
        let requirements = list(doc, "submission_requirements", 64)?
            .iter()
            .map(|r| Requirement::parse(r, &descriptors, 0, &mut budget))
            .collect::<Result<_>>()?;
        Ok(Self {
            id,
            descriptors,
            requirements,
            formats: Formats::parse(doc.get("format"))?,
        })
    }
    pub fn required(&self) -> bool {
        // CredentialsRequired falls back to the presence of descriptors
        // even for a pick group whose minimum is zero.
        !self.descriptors.is_empty()
    }
    pub fn vp_format(&self) -> Result<&'static str> {
        if self.formats.allows_vp("jwt_vp", "ES256") {
            Ok("jwt_vp")
        } else if self.formats.allows_vp("ldp_vp", ld::PROOF) {
            Ok("ldp_vp")
        } else {
            Err(Error::invalid("no compatible VP format"))
        }
    }
    fn match_order(&self, cs: &[Credential]) -> Result<([usize; 64], Order)> {
        let mut candidates = [usize::MAX; 64];
        let mut available = 0u64;
        for (i, d) in self.descriptors.iter().enumerate() {
            if let Some(index) = cs
                .iter()
                .position(|c| self.formats.matches(c.format(), &c.proof_type) && d.matches(c))
            {
                available |= 1 << i;
                candidates[i] = index;
            } else if self.requirements.is_empty() {
                return Err(unsatisfied());
            }
        }
        let mut selected = Order::new();
        if self.requirements.is_empty() {
            for i in 0..self.descriptors.len() {
                selected.insert(i);
            }
        } else {
            for r in &self.requirements {
                selected.extend(&r.select(available).ok_or_else(unsatisfied)?);
            }
        }
        Ok((candidates, selected))
    }
    pub fn matches(&self, cs: &[Credential]) -> bool {
        self.match_order(cs).is_ok()
    }
    pub fn select(&self, cs: &[Credential]) -> Result<Selection> {
        let (candidates, order) = self.match_order(cs)?;
        let mut out = Selection {
            indices: Vec::with_capacity(order.entries().len()),
            fields: BTreeMap::new(),
            mapping: Vec::with_capacity(order.entries().len()),
        };
        let mut budget = DisclosureBudget::new();
        for &descriptor in order.entries() {
            let mut i = descriptor as usize;
            let idx = candidates[i];
            // Basic matching emits a slot for each descriptor. A group
            // match instead deduplicates selected credentials and associates
            // each with the first matching descriptor in the definition.
            if !self.requirements.is_empty() {
                if out.indices.contains(&idx) {
                    continue;
                }
                i = candidates
                    .iter()
                    .position(|&n| n == idx)
                    .ok_or_else(invalid)?;
            }
            let d = &self.descriptors[i];
            out.mapping.push((i, out.indices.len()));
            out.indices.push(idx);
            for f in &d.fields {
                if let Some(id) = &f.id {
                    let val = f.resolve(&cs[idx].document).ok_or_else(unsatisfied)?;
                    budget.charge(id.len())?;
                    match &val {
                        path::Found::Value(value) => budget.visit(value)?,
                        path::Found::Capture(s) => budget.charge(s.len())?,
                        path::Found::Absent => (),
                    }
                    out.fields.insert(id.clone(), val.value());
                }
            }
        }
        Ok(out)
    }
    pub fn submission(&self, cs: &[Credential], selection: &Selection) -> Result<Value> {
        let mut maps = Vec::new();
        for &(i, slot) in &selection.mapping {
            let id = &self.descriptors.get(i).ok_or_else(invalid)?.id;
            let position = selection.indices.get(slot).ok_or_else(invalid)?;
            let c = cs.get(*position).ok_or_else(invalid)?;
            let path = if selection.indices.len() == 1 {
                "$.verifiableCredential".to_owned()
            } else {
                format!("$.verifiableCredential[{slot}]")
            };
            maps.push(json!({"id":id,"path":path,"format":c.format()}));
        }
        let mut result = json!({"id":Uuid::new_v4().to_string(),"definition_id":self.id});
        if !maps.is_empty() {
            result["descriptor_map"] = maps.into()
        }
        Ok(result)
    }
    pub fn validate_format(&self, p: &Presentation) -> Result<()> {
        let compatible = if let Some(s) = p.raw.as_str() {
            self.formats
                .allows_vp("jwt_vp", Compact::parse_iam(s)?.alg()?)
        } else {
            self.formats.allows_vp("ldp_vp", ld::PROOF)
        };
        if compatible {
            Ok(())
        } else {
            Err(Error::invalid("disallowed VP proof format"))
        }
    }
    /// Verify a multi-VP submission against one wallet owner. The outer
    /// descriptor selects a VP and its nested path selects the exact VC.
    pub fn validate_envelope(
        &self,
        proofs: &[Presentation],
        submission: &Value,
    ) -> Result<Selection> {
        if let [proof] = proofs {
            return self.validate(proof, submission);
        }
        let first = proofs.first().ok_or_else(invalid)?;
        if proofs.len() > 8 || submission["definition_id"] != self.id {
            return Err(invalid());
        }
        field(submission, "id")?;
        let mut credentials = Vec::new();
        let mut seen = HashSet::new();
        let mut source = Vec::new();
        for (index, proof) in proofs.iter().enumerate() {
            self.validate_format(proof)?;
            if proof.holder != first.holder || proof.credentials.is_empty() {
                return Err(invalid());
            }
            for credential in &proof.credentials {
                if !seen.insert(&credential.id) || credentials.len() >= 64 {
                    return Err(invalid());
                }
                credentials.push(credential.clone());
                source.push(index);
            }
        }
        let selection = self.select(&credentials)?;
        let maps = list(submission, "descriptor_map", 64)?;
        if maps.len() != selection.mapping.len() {
            return Err(invalid());
        }
        let mut ids = HashSet::new();
        for map in maps {
            let id = field(map, "id")?;
            if !ids.insert(id) {
                return Err(invalid());
            }
            let (_, slot) = selection
                .mapping
                .iter()
                .find(|(i, _)| self.descriptors[*i].id == id)
                .ok_or_else(invalid)?;
            let pos = selection.indices[*slot];
            let idx = source[pos];
            let p = &proofs[idx];
            let inner = &map["path_nested"];
            if field(map, "format")? != p.format()
                || field(map, "path")? != format!("$[{idx}]")
                || inner.get("path_nested").is_some()
                || inner.get("id").is_some_and(|v| v != id)
                || field(inner, "format")? != credentials[pos].format()
                || Path::parse(field(inner, "path")?)?.find(&p.document)
                    != Some(&credentials[pos].raw)
            {
                return Err(invalid());
            }
        }
        Ok(selection)
    }
    /// Resolve descriptor paths only within the already authenticated envelope.
    /// A valid but unrelated signed credential cannot stand in for its target.
    pub fn validate(&self, p: &Presentation, submission: &Value) -> Result<Selection> {
        self.validate_format(p)?;
        field(submission, "id")?;
        if submission["definition_id"] != self.id {
            return Err(invalid());
        }
        let selection = self.select(&p.credentials)?;
        let mappings = list(submission, "descriptor_map", 64)?;
        if mappings.len() != selection.mapping.len() {
            return Err(invalid());
        }
        let mut seen = HashSet::new();
        for m in mappings {
            let id = field(m, "id")?;
            if !seen.insert(id) {
                return Err(invalid());
            }
            let (_, slot) = selection
                .mapping
                .iter()
                .find(|(i, _)| self.descriptors[*i].id == id)
                .ok_or_else(invalid)?;
            let expected = &p.credentials[selection.indices[*slot]];
            let mapping = if let Some(nested) = m.get("path_nested") {
                if !matches!(field(m, "path")?, "$" | "$[0]")
                    || field(m, "format")? != p.format()
                    || nested.get("id").is_some_and(|v| v != id)
                {
                    return Err(invalid());
                }
                nested
            } else {
                m
            };
            if mapping.get("path_nested").is_some()
                || field(mapping, "format")? != expected.format()
            {
                return Err(invalid());
            }
            let path = field(mapping, "path")?;
            let path = path
                .strip_prefix("$[0]")
                .map_or_else(|| path.to_string(), |suffix| format!("${suffix}"));
            let target = Path::parse(&path)?.find(&p.document).ok_or_else(invalid)?;
            if target != &expected.raw {
                return Err(Error::invalid(
                    "descriptor does not reference the matching credential",
                ));
            }
        }
        Ok(selection)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn credential() -> Credential {
        Credential::stored(&json!({"@context":[ld::VC,ld::NUTS],"id":"did:web:nuts.nl#vc","issuer":"did:web:nuts.nl",
            "issuanceDate":"2024-01-01T00:00:00Z","type":["VerifiableCredential","NutsOrganizationCredential"],
            "credentialSubject":{"id":"did:web:nuts.nl","organization":{"city":"IJbergen","name":"care"}}}).to_string()).unwrap()
    }
    #[test]
    fn credential_and_holder_algorithms_are_independent() {
        let map = json!({"jwt_vc":{"alg":["PS256"]},"jwt_vp":{"alg":["PS256"]}});
        let formats = Formats::parse(Some(&map)).unwrap();
        assert!(formats.matches("jwt_vc", "PS256"));
        assert!(!formats.matches("jwt_vc", "ES256"));
        assert!(formats.allows_vp("jwt_vp", "ES256"));
        assert!(!formats.allows_vp("jwt_vp", "none"));
        assert!(!formats.allows_vp("ldp_vp", ld::PROOF));
        let unknown = Formats::parse(Some(&json!({"jwt_vp":{"alg":["HS256"]}}))).unwrap();
        assert!(!unknown.allows_vp("jwt_vp", "ES256"));
    }
    #[test]
    fn empty_authorization_resources_are_not_signed_claims() {
        let c=Credential::stored(&json!({"@context":[ld::VC,ld::NUTS],"type":["VerifiableCredential","NutsAuthorizationCredential"],"id":"did:web:nuts.nl#vc",
            "issuer":"did:web:nuts.nl","issuanceDate":"2024-01-01T00:00:00Z",
            "credentialSubject":{"id":"did:web:nuts.nl","purposeOfUse":"example","resources":[]}}).to_string()).unwrap();
        assert_eq!(c.raw["credentialSubject"]["resources"], json!([]));
        assert!(c.subject_data().get("resources").is_none());
        let d=Definition::parse(&json!({"id":"example","input_descriptors":[{"id":"d","constraints":{"fields":[{"path":["$.credentialSubject.resources"]}]}}]})).unwrap();
        assert!(!d.matches(&[c]));
    }
    #[test]
    fn repeated_projections_are_bounded_before_cloning() {
        let mut c = credential();
        c.document["data"] = "x".repeat(nuts_core::BODY_LIMIT / 2).into();
        let fields: Vec<_> = (0..5)
            .map(|i| json!({"id":i.to_string(),"path":["$.data"]}))
            .collect();
        let def = Definition::parse(
            &json!({"id":"many","input_descriptors":[{"id":"d","constraints":{"fields":fields}}]}),
        )
        .unwrap();
        let cs = [c];
        assert!(def.matches(&cs));
        assert!(def.select(&cs).is_err());
    }
    #[test]
    fn nested_and_mappings() {
        let mut v = json!({"id":"example","input_descriptors":[
            {"id":"a","group":["org"],"constraints":{"fields":[{"id":"city","path":["$.credentialSubject.organization.city"],"filter":{"type":"string","const":"IJbergen"}}]}},
            {"id":"b","group":["absent"],"constraints":{"fields":[{"path":["$.absent"]}]}}],
            "submission_requirements":[{"rule":"pick","count":1,"from_nested":[{"rule":"all","from":"absent"},{"rule":"all","from":"org"}]}]});
        let def = Definition::parse(&v).unwrap();
        let cs = [credential()];
        let sel = def.select(&cs).unwrap();
        assert_eq!(sel.fields["city"], "IJbergen");
        assert_eq!(
            def.submission(&cs, &sel).unwrap()["descriptor_map"][0]["path"],
            "$.verifiableCredential"
        );
        v["submission_requirements"][0]["count"] = 2.into();
        assert!(!Definition::parse(&v).unwrap().matches(&cs));
        v["submission_requirements"][0]["from"] = "org".into();
        assert!(Definition::parse(&v).is_err());
    }
    #[test]
    fn type_filter_on_array_and_malformed_constraints() {
        let mut d = json!({"id":"test","input_descriptors":[{"id":"d","constraints":{"fields":[{"path":["$.type"],"filter":{"type":"string","const":"NutsOrganizationCredential"}}]}}]});
        assert!(Definition::parse(&d).unwrap().matches(&[credential()]));
        d["input_descriptors"][0]["constraints"]["fields"][0]["filter"]["const"] = "Missing".into();
        assert!(!Definition::parse(&d).unwrap().matches(&[credential()]));
        for filter in [
            json!({"type":"string","pattern":"["}),
            json!({"type":"string","pattern":"(a)(b)"}),
            json!({"unknown":1}),
        ] {
            d["input_descriptors"][0]["constraints"]["fields"][0]["filter"] = filter;
            assert!(Definition::parse(&d).is_err());
        }
    }
}
