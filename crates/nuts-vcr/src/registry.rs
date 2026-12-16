//! Distributed registry. Paths are hashes of length-delimited expanded IRIs.
//! Go flattens @id and @value at their current path. A type only activates
//! its scoped context. An @list contributes values without an extra level.
mod phonetics;
use crate::{Credential, Vcr};
use nuts_core::{Error, Result, b64, digest, now};
use nuts_storage::Tx;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::sync::LazyLock;
use tracing::Instrument;

const MAX_TERMS: usize = 512;
const MAX_FILTERS: usize = 32;
const MAX_RESULT_BYTES: usize = 20 * 1024 * 1024;
const PAGE: usize = 16;

fn child(path: &Sha256, iri: &str) -> Sha256 {
    let mut next = path.clone();
    next.update((iri.len() as u64).to_be_bytes());
    next.update(iri);
    next
}
fn path(parts: &[&str]) -> String {
    b64(parts
        .iter()
        .fold(Sha256::new(), |p, s| child(&p, s))
        .finalize())
}

const SUBJECT: &str = "https://www.w3.org/2018/credentials#credentialSubject";
const ORG: &str = "http://schema.org/organization";
static NAME: LazyLock<String> =
    LazyLock::new(|| path(&[SUBJECT, ORG, "http://schema.org/legalname"]));
static CITY: LazyLock<String> = LazyLock::new(|| path(&[SUBJECT, ORG, "http://schema.org/city"]));
static HOLDER: LazyLock<String> = LazyLock::new(|| path(&[SUBJECT]));
static ISSUER: LazyLock<String> =
    LazyLock::new(|| path(&["https://www.w3.org/2018/credentials#issuer"]));
static ID: LazyLock<String> = LazyLock::new(|| path(&[]));

struct Term {
    path: String,
    value: String,
}
pub(crate) struct Terms(Vec<Term>);
impl Terms {
    pub(crate) fn expand(doc: &json_ld::ExpandedDocument, wildcard: Option<&str>) -> Result<Self> {
        let mut out = Self(Vec::new());
        for object in doc.iter() {
            out.visit(object, &Sha256::new(), 0, wildcard)?;
        }
        if wildcard.is_some() {
            out.transform_query();
        } else {
            out.index_phonetics()?;
        }
        Ok(out)
    }

    /// The tag tries indexes in default.index.yaml order. The longest
    /// matching leading sequence wins, with earlier indexes winning ties.
    /// Organization name selects the phonetic index unless the subject
    /// index is longer, or an exact single-part index wins a tie.
    fn transform_query(&mut self) {
        let has = |p: &str| self.0.iter().any(|t| t.path == p);
        if !has(&NAME) || has(&HOLDER) || (!has(&CITY) && (has(&ID) || has(&ISSUER))) {
            return;
        }
        for path in [&*NAME, &*CITY] {
            if let Some(term) = self.0.iter_mut().find(|t| t.path == *path)
                && let Some(s) = term.value.strip_prefix("s:")
                && s != "*"
            {
                let (value, suffix) = s.strip_suffix('*').map_or((s, ""), |v| (v, "*"));
                term.value = format!("p:{}{}", phonetics::code(value), suffix);
            }
        }
    }

    fn index_phonetics(&mut self) -> Result<()> {
        let mut extra = Vec::new();
        for term in &self.0 {
            if (term.path == *NAME || term.path == *CITY)
                && let Some(s) = term.value.strip_prefix("s:")
            {
                for token in s.split_ascii_whitespace().chain(std::iter::once(s)) {
                    if self.0.len() + extra.len() >= MAX_TERMS {
                        return Err(Error::invalid("too many phonetic index terms"));
                    }
                    extra.push(Term {
                        path: term.path.clone(),
                        value: format!("p:{}", phonetics::code(token)),
                    });
                }
            }
        }
        self.0.extend(extra);
        Ok(())
    }
    fn push(&mut self, path: &Sha256, mut value: String, wildcard: Option<&str>) -> Result<()> {
        if self.0.len() >= MAX_TERMS || value.contains('\0') {
            return Err(Error::invalid("invalid or excessive registry search terms"));
        }
        if wildcard.is_some_and(|s| value.strip_prefix("s:") == Some(s)) {
            value = "s:*".to_string();
        }
        self.0.push(Term {
            path: b64(path.clone().finalize()),
            value,
        });
        Ok(())
    }
    fn visit(
        &mut self,
        object: &json_ld::Object,
        path: &Sha256,
        depth: u8,
        wildcard: Option<&str>,
    ) -> Result<()> {
        if depth > 32 {
            return Err(Error::invalid("registry term nesting limit"));
        }
        match object {
            json_ld::Object::Value(v) => {
                let text = if let Some(s) = v.as_str() {
                    format!("s:{s}")
                } else if let Some(b) = v.as_bool() {
                    format!("b:{b}")
                } else if let Some(n) = v.as_number() {
                    let value = n
                        .as_str()
                        .parse::<f64>()
                        .ok()
                        .filter(|v| v.is_finite())
                        .ok_or_else(|| Error::invalid("invalid numerical registry term"))?;
                    format!("n:{value}")
                } else if let json_ld::object::Value::Json(data) = v {
                    let mut literal = serde_json::to_value(data)?;
                    literal.sort_all_objects();
                    format!("j:{literal}")
                } else {
                    return Err(Error::invalid("unsupported JSON-LD search value"));
                };
                self.push(path, text, wildcard)?;
            }
            json_ld::Object::List(items) => {
                for item in items.iter() {
                    self.visit(item, path, depth + 1, wildcard)?;
                }
            }
            json_ld::Object::Node(node) => {
                if node.included.is_some() || node.reverse_properties.is_some() {
                    return Err(Error::invalid("unsupported JSON-LD graph term"));
                }
                if let Some(id) = node.id.as_ref() {
                    self.push(path, format!("s:{}", id.as_str()), wildcard)?;
                }
                if let Some(graph) = node.graph() {
                    let next = child(path, "@graph");
                    for entry in graph {
                        self.visit(entry, &next, depth + 1, wildcard)?;
                    }
                }
                for (iri, items) in node.properties().iter() {
                    let next = child(path, iri.as_str());
                    for item in items {
                        self.visit(item, &next, depth + 1, wildcard)?;
                    }
                }
            }
        }
        Ok(())
    }
    pub(crate) async fn register(&self, tx: &mut Tx, id: &str) -> Result<()> {
        if self.0.is_empty() {
            return Err(Error::invalid("registry entry without an identifier"));
        }
        sqlx::query("INSERT INTO nuts_registry(credential_id) VALUES($1) ON CONFLICT DO NOTHING")
            .bind(id)
            .execute(&mut **tx)
            .await?;
        // Bound each insert to 193 parameters, including the shared ID.
        for batch in self.0.chunks(64) {
            let placeholders = (0..batch.len())
                .map(|i| {
                    let p = i * 3 + 2;
                    format!("($1,${p},${},${})", p + 1, p + 2)
                })
                .collect::<Vec<_>>()
                .join(",");
            let sql = format!(
                "INSERT INTO nuts_registry_term(credential_id,iri_path,exact_hash,search_value) VALUES {placeholders} ON CONFLICT DO NOTHING"
            );
            let mut query = sqlx::query(&sql).bind(id);
            for term in batch {
                query = query
                    .bind(&term.path)
                    .bind(digest(&term.value))
                    .bind(&term.value);
            }
            query.execute(&mut **tx).await?;
        }
        Ok(())
    }
    fn query(&self, allow_untrusted: bool) -> Result<(String, Vec<String>)> {
        if self.0.len() > MAX_FILTERS {
            return Err(Error::invalid("too many registry filters"));
        }
        let mut sql = String::from(
            "SELECT c.id,c.raw FROM nuts_registry r JOIN credential c ON r.credential_id=c.id WHERE c.id>$1",
        );
        if !allow_untrusted {
            sql.push_str(" AND EXISTS(SELECT 1 FROM nuts_trust t WHERE t.credential_type=c.type AND t.issuer=c.issuer AND t.trusted=1)");
        }
        let mut args = Vec::new();
        // Generate only parameter numbers. All caller values are bound.
        let mut bind = |v: String| {
            args.push(v);
            args.len() + 1
        };
        for term in &self.0 {
            let path = bind(term.path.clone());
            sql.push_str(&format!(
                " AND c.id IN (SELECT credential_id FROM nuts_registry_term WHERE iri_path=${path}"
            ));
            if term.value == "s:*" {
                // Existence checks match every scalar type.
            } else if let Some(prefix) = term.value.strip_suffix('*') {
                let param = bind(prefix.to_owned());
                sql.push_str(&format!(
                    " AND substr(search_value,1,length(${param}))=${param}"
                ));
            } else {
                let hash = bind(digest(&term.value));
                let value = bind(term.value.clone());
                sql.push_str(&format!(
                    " AND exact_hash=${hash} AND search_value=${value}"
                ));
            }
            sql.push(')');
        }
        sql.push_str(&format!(" ORDER BY c.id LIMIT {PAGE}"));
        Ok((sql, args))
    }
}
impl Vcr {
    /// Backfill installations that distributed credentials before migration
    /// 006. An interrupted or concurrent backfill is safe to retry.
    pub(crate) async fn index_registry(&self) -> Result<()> {
        loop {
            let rows:Vec<String>=sqlx::query_scalar("SELECT c.raw FROM nuts_registry r JOIN credential c ON c.id=r.credential_id WHERE NOT EXISTS(SELECT 1 FROM nuts_registry_term t WHERE t.credential_id=r.credential_id) ORDER BY c.id LIMIT 16")
                .fetch_all(self.db.pool()).await?;
            if rows.is_empty() {
                return Ok(());
            }
            for raw in rows {
                let c = Credential::stored(&raw)?;
                let terms = self.contexts.registry_terms(&c.document, false).await?;
                let mut tx = self.db.begin().await?;
                terms.register(&mut tx, &c.id).await?;
                tx.commit().await?;
            }
        }
    }

    pub async fn search_registry(
        &self,
        query: &Value,
        allow_untrusted: bool,
    ) -> Result<Vec<Credential>> {
        let terms = if query.is_null() || query.as_object().is_some_and(|o| o.is_empty()) {
            Terms(Vec::new())
        } else {
            if !query.is_object()
                || query["credentialSubject"]
                    .as_array()
                    .is_some_and(|s| s.len() > 1)
            {
                return Err(Error::invalid("invalid JSON-LD query"));
            }
            self.contexts.registry_terms(query, true).await?
        };
        let (sql, args) = terms.query(allow_untrusted)?;
        let mut results = Vec::new();
        let mut after = String::new();
        let mut bytes = 0;
        loop {
            let mut page = sqlx::query_as(&sql).bind(&after);
            for arg in &args {
                page = page.bind(arg);
            }
            // Release the connection before status checks, including on
            // single-connection in-memory databases.
            let rows: Vec<(String, String)> = page
                .fetch_all(self.db.pool())
                .instrument(self.db.sql_span("SELECT"))
                .await?;
            let last = rows.len() < PAGE;
            for (id, raw) in rows {
                after = id;
                let c = Credential::stored(&raw)?;
                if c.valid_at(now()) && !self.revoked(&c).await.unwrap_or(true) {
                    bytes += raw.len();
                    if bytes > MAX_RESULT_BYTES {
                        return Err(Error::invalid(
                            "registry result too large, narrow the query",
                        ));
                    }
                    results.push(c);
                }
            }
            if last {
                return Ok(results);
            }
        }
    }
}
