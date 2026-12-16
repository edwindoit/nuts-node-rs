use super::{invalid, list, only, path::Field};
use crate::Credential;
use nuts_core::{Error, Result, field};
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Clone, Default)]
pub(super) struct Formats(BTreeMap<String, Vec<String>>);
impl Formats {
    pub fn parse(value: Option<&Value>) -> Result<Self> {
        let mut f = Self::default();
        if let Some(v) = value {
            for (name, spec) in v.as_object().ok_or_else(invalid)? {
                let key = match name.as_str() {
                    "jwt_vp" | "jwt_vc" | "jwt_vp_json" | "jwt_vc_json" | "jwt" => "alg",
                    "ldp_vp" | "ldp_vc" | "ldp" => "proof_type",
                    _ => return Err(invalid()),
                };
                only(spec, &[key])?;
                let supported = list(spec, key, 32)?
                    .iter()
                    .map(|s| {
                        s.as_str()
                            .filter(|s| !s.is_empty())
                            .map(String::from)
                            .ok_or_else(invalid)
                    })
                    .collect::<Result<Vec<_>>>()?;
                if supported.is_empty() {
                    return Err(invalid());
                }
                if f.0
                    .insert(name.trim_end_matches("_json").to_owned(), supported)
                    .is_some()
                {
                    return Err(invalid());
                }
            }
        }
        Ok(f)
    }
    pub fn matches(&self, format: &str, proof: &str) -> bool {
        if self.0.is_empty() {
            return true;
        }
        let entry = self
            .0
            .get(format)
            .or_else(|| self.0.get(format.split('_').next()?));
        entry.is_some_and(|supported| proof.is_empty() || supported.iter().any(|p| p == proof))
    }
    pub fn allows_vp(&self, f: &str, alg: &str) -> bool {
        // v6.2.23 pe.ChooseVPFormat negotiates the envelope format by
        // name. The holder's DID supplies its own signing algorithm. E.g.
        // the pinned X509 policy names PS256 for both entries, but a web
        // holder presents its PS256 credential with an ES256 signature.
        // Never apply that rule to VC proof algorithms or to JOSE verification.
        if f == "jwt_vp" {
            let allowed = nuts_crypto::IAM_ALGORITHMS;
            if !allowed.contains(&alg) {
                return false;
            }
            if let Some(algs) = self.0.get("jwt_vp") {
                return algs.iter().any(|a| allowed.contains(&a.as_str()));
            }
        }
        !self.0.keys().any(|k| k.ends_with("_vp")) || self.matches(f, alg)
    }
}
#[derive(Clone)]
pub(super) struct Descriptor {
    pub id: String,
    pub groups: Vec<String>,
    pub fields: Vec<Field>,
    formats: Formats,
    self_issued: bool,
    holder_fields: Vec<String>,
    same: Vec<Vec<String>>,
}
impl Descriptor {
    pub fn parse(v: &Value) -> Result<Self> {
        only(
            v,
            &["id", "constraints", "format", "group", "name", "purpose"],
        )?;
        let id = field(v, "id")?.to_owned();
        if id.len() > 256 {
            return Err(invalid());
        }
        let groups = list(v, "group", 32)?
            .iter()
            .map(|s| {
                s.as_str()
                    .filter(|s| !s.is_empty())
                    .map(String::from)
                    .ok_or_else(invalid)
            })
            .collect::<Result<_>>()?;
        let mut d = Self {
            id,
            groups,
            formats: Formats::parse(v.get("format"))?,
            fields: Vec::new(),
            self_issued: false,
            holder_fields: Vec::new(),
            same: Vec::new(),
        };
        let Some(c) = v.get("constraints") else {
            return Ok(d);
        };
        only(
            c,
            &[
                "fields",
                "subject_is_issuer",
                "is_holder",
                "same_subject",
                "limit_disclosure",
                "statuses",
            ],
        )?;
        if let Some(limit) = c.get("limit_disclosure")
            && limit != "preferred"
        {
            return Err(Error::invalid(
                "selective disclosure is not supported by this proof suite",
            ));
        }
        if let Some(s) = c.get("statuses") {
            only(s, &["active", "revoked", "suspended"])?;
            for state in ["active", "revoked", "suspended"] {
                if let Some(entry) = s.get(state) {
                    only(entry, &["directive"])?;
                    if !matches!(
                        field(entry, "directive")?,
                        "required" | "preferred" | "allowed" | "disallowed"
                    ) {
                        return Err(invalid());
                    }
                }
            }
            if s["active"]["directive"] == "disallowed"
                || s["revoked"]["directive"] == "required"
                || s["suspended"]["directive"] == "required"
            {
                return Err(invalid());
            }
        }
        if c.get("subject_is_issuer").is_some() {
            d.self_issued = match field(c, "subject_is_issuer")? {
                "required" => true,
                "preferred" => false,
                _ => return Err(invalid()),
            };
        }
        d.fields = list(c, "fields", 64)?
            .iter()
            .map(Field::parse)
            .collect::<Result<_>>()?;
        for key in ["same_subject", "is_holder"] {
            for entry in list(c, key, 16)? {
                only(entry, &["field_id", "directive"])?;
                if entry["directive"] != "required" && entry["directive"] != "preferred" {
                    return Err(invalid());
                }
                let ids = list(entry, "field_id", 32)?
                    .iter()
                    .map(|v| {
                        v.as_str()
                            .filter(|id| d.fields.iter().any(|f| f.id.as_deref() == Some(*id)))
                            .map(String::from)
                            .ok_or_else(invalid)
                    })
                    .collect::<Result<Vec<_>>>()?;
                if ids.is_empty() {
                    return Err(invalid());
                }
                if entry["directive"] == "preferred" {
                    continue;
                }
                match key {
                    "is_holder" => d.holder_fields.extend(ids),
                    _ => d.same.push(ids),
                }
            }
        }
        Ok(d)
    }
    pub fn matches(&self, c: &Credential) -> bool {
        if self.self_issued && c.subject != c.issuer
            || !self.formats.matches(c.format(), &c.proof_type)
        {
            return false;
        }
        let doc = &c.document;
        if !self.fields.iter().all(|f| f.resolve(doc).is_some()) {
            return false;
        }
        let get = |id: &str| {
            self.fields
                .iter()
                .find(|f| f.id.as_deref() == Some(id))?
                .resolve(doc)
        };
        for id in &self.holder_fields {
            if get(id).and_then(|v| v.as_str().map(|s| s == c.subject)) != Some(true) {
                return false;
            }
        }
        for group in &self.same {
            let Some(first) = get(&group[0]) else {
                return false;
            };
            if first.as_str().is_none()
                || group
                    .iter()
                    .skip(1)
                    .any(|id| get(id).is_none_or(|v| v.as_str() != first.as_str()))
            {
                return false;
            }
        }
        true
    }
}
