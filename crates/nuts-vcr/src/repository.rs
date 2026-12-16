use crate::{Credential, Vcr, raw_string};
use nuts_core::{Error, Result, now, timestamp};
use nuts_storage::Tx;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use tracing::Instrument;

fn missing() -> Error {
    Error::missing("credential not found")
}
/// Only object paths ending in strings are searchable. Refuse ambiguous
/// keys instead of conflating literal dots with nested path components.
fn index<'a>(value: &'a Value, path: &str, entries: &mut BTreeMap<String, &'a str>) -> Result<()> {
    if path.len() > 100 || entries.len() > 256 {
        return Err(Error::invalid("too many or too long credential properties"));
    }
    if let Some(s) = value.as_str() {
        if path != "credentialSubject.id" {
            entries.insert(path.to_owned(), s);
        }
    } else if let Some(obj) = value.as_object() {
        for (k, v) in obj {
            if k.contains('.') || k.is_empty() {
                continue;
            }
            index(v, &format!("{path}.{k}"), entries)?;
        }
    }
    Ok(())
}
impl Credential {
    /// Store the exact wire value once. Different documents must never
    /// overwrite a credential referenced by an issuer, wallet or directory.
    pub async fn persist(&self, tx: &mut Tx) -> Result<()> {
        if self.subject.len() > 370 || !self.subject.starts_with("did:") {
            return Err(Error::invalid("credential subject must be a DID"));
        }
        let raw = raw_string(&self.raw)?;
        let result=sqlx::query("INSERT INTO credential(id,issuer,subject_id,raw,type) VALUES($1,$2,$3,$4,$5) ON CONFLICT(id) DO NOTHING")
            .bind(&self.id).bind(&self.issuer).bind(&self.subject).bind(&raw).bind(&self.kind).execute(&mut **tx).await?;
        if result.rows_affected() == 0 {
            let existing: String = sqlx::query_scalar("SELECT raw FROM credential WHERE id=$1")
                .bind(&self.id)
                .fetch_one(&mut **tx)
                .await?;
            if existing != raw {
                return Err(Error::conflict(
                    "credential with this ID already exists with different contents",
                ));
            }
            return Ok(());
        }
        let mut properties = BTreeMap::new();
        index(self.subject_data(), "credentialSubject", &mut properties)?;
        for (path, value) in properties {
            sqlx::query("INSERT INTO credential_prop(credential_id,path,value) VALUES($1,$2,$3)")
                .bind(&self.id)
                .bind(path)
                .bind(value)
                .execute(&mut **tx)
                .await?;
        }
        Ok(())
    }
}
async fn trust(tx: &mut Tx, kind: &str, issuer: &str, enabled: bool) -> Result<()> {
    if kind.is_empty()
        || kind.len() > 255
        || !issuer.starts_with("did:")
        || issuer.len() > 8192
        || issuer.contains(['#', ' '])
    {
        return Err(Error::invalid("invalid credential type or issuer"));
    }
    sqlx::query("INSERT INTO nuts_trust(credential_type,issuer,trusted) VALUES($1,$2,$3) ON CONFLICT(credential_type,issuer) DO UPDATE SET trusted=excluded.trusted")
        .bind(kind).bind(issuer).bind(i16::from(enabled)).execute(&mut **tx).await?;
    Ok(())
}
impl Vcr {
    pub(crate) async fn store_issued(&self, c: &Credential) -> Result<()> {
        let mut tx = self.db.begin().await?;
        c.persist(&mut tx).await?;
        sqlx::query("INSERT INTO issued_credential(id) VALUES($1)")
            .bind(&c.id)
            .execute(&mut *tx)
            .await?;
        trust(&mut tx, &c.kind, &c.issuer, true).await?;
        tx.commit().await?;
        Ok(())
    }
    pub async fn put_wallet(&self, holder: &str, raw: &Value, distributed: bool) -> Result<()> {
        let c = self
            .verify_credential(raw, now())
            .await
            .map_err(|e| Error::invalid(e.detail))?;
        if c.subject != holder {
            return Err(Error::invalid(
                "subject does not own DID specified by credentialSubject.ID",
            ));
        }
        self.vdr.local(holder).await?;
        let mut tx = self.db.begin().await?;
        c.persist(&mut tx).await?;
        // Registry-delivered authorization credentials are never selected for presentation.
        if !distributed || c.kind != "NutsAuthorizationCredential" {
            sqlx::query("INSERT INTO wallet_credential(credential_id,holder_did) VALUES($1,$2) ON CONFLICT DO NOTHING")
            .bind(&c.id).bind(holder).execute(&mut *tx).await?;
        }
        if distributed {
            sqlx::query(
                "INSERT INTO nuts_registry(credential_id) VALUES($1) ON CONFLICT DO NOTHING",
            )
            .bind(&c.id)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }
    pub async fn remove(&self, holder: &str, id: &str) -> Result<()> {
        let r =
            sqlx::query("DELETE FROM wallet_credential WHERE holder_did=$1 AND credential_id=$2")
                .bind(holder)
                .bind(id)
                .execute(self.db.pool())
                .await?;
        if r.rows_affected() == 0 {
            return Err(missing());
        }
        Ok(())
    }
    pub async fn wallet(&self, holder: &str, valid_only: bool) -> Result<Vec<Credential>> {
        let records:Vec<String>=sqlx::query_scalar("SELECT c.raw FROM credential c JOIN wallet_credential w ON c.id=w.credential_id WHERE w.holder_did=$1 ORDER BY c.id")
            .bind(holder).fetch_all(self.db.pool()).instrument(self.db.sql_span("SELECT")).await?;
        let mut result = Vec::with_capacity(records.len());
        for raw in records {
            let credential = Credential::stored(&raw)?;
            if credential.subject != holder {
                return Err(Error::internal());
            }
            if !valid_only
                || (credential.valid_at(now()) && !self.revoked(&credential).await.unwrap_or(true))
            {
                result.push(credential)
            }
        }
        Ok(result)
    }
    pub async fn issued(&self, id: &str) -> Result<Credential> {
        let raw: String = sqlx::query_scalar(
            "SELECT c.raw FROM credential c JOIN issued_credential i ON i.id=c.id WHERE i.id=$1",
        )
        .bind(id)
        .fetch_optional(self.db.pool())
        .await?
        .ok_or_else(missing)?;
        Credential::stored(&raw)
    }
    pub async fn issued_by(
        &self,
        issuer: &str,
        kind: &str,
        subject: Option<&str>,
    ) -> Result<Vec<Credential>> {
        if !issuer.starts_with("did:") || kind.is_empty() {
            return Err(Error::invalid("missing issuer or credential type"));
        }
        let rows:Vec<String>=sqlx::query_scalar("SELECT c.raw FROM credential c JOIN issued_credential i ON i.id=c.id WHERE c.issuer=$1 AND c.type=$2 AND ($3='' OR c.subject_id=$3) ORDER BY c.id")
            .bind(issuer).bind(kind).bind(subject.unwrap_or("")).fetch_all(self.db.pool()).instrument(self.db.sql_span("SELECT")).await?;
        rows.iter().map(|r| Credential::stored(r)).collect()
    }
    pub async fn change_trust(&self, kind: &str, issuer: &str, enabled: bool) -> Result<()> {
        let mut tx = self.db.begin().await?;
        trust(&mut tx, kind, issuer, enabled).await?;
        tx.commit().await?;
        Ok(())
    }
    pub async fn issuers(&self, kind: &str, trusted: bool) -> Result<Vec<String>> {
        let query = if trusted {
            "SELECT issuer FROM nuts_trust WHERE credential_type=$1 AND trusted=1 ORDER BY issuer"
        } else {
            "SELECT DISTINCT c.issuer FROM nuts_registry r JOIN credential c ON r.credential_id=c.id WHERE c.type=$1 AND NOT EXISTS (SELECT 1 FROM nuts_trust t WHERE t.credential_type=c.type AND t.issuer=c.issuer AND t.trusted=1) ORDER BY c.issuer"
        };
        Ok(sqlx::query_scalar(query)
            .bind(kind)
            .fetch_all(self.db.pool())
            .instrument(self.db.sql_span("SELECT"))
            .await?)
    }
    pub async fn registered(&self, id: &str) -> Result<Credential> {
        let raw:String=sqlx::query_scalar("SELECT c.raw FROM credential c JOIN nuts_registry r ON r.credential_id=c.id WHERE c.id=$1")
            .bind(id).fetch_optional(self.db.pool()).await?.ok_or_else(missing)?;
        let credential = Credential::stored(&raw)?;
        if !credential.valid_at(now()) {
            return Err(missing());
        }
        Ok(credential)
    }
    pub async fn search_registry(
        &self,
        query: &Value,
        allow_untrusted: bool,
    ) -> Result<Vec<Credential>> {
        let empty = json!({});
        let query = if query.is_null() { &empty } else { query };
        if !query.is_object()
            || (query != &empty && query.get("@context").is_none())
            || query["credentialSubject"]
                .as_array()
                .is_some_and(|s| s.len() > 1)
        {
            return Err(Error::invalid("invalid JSON-LD query"));
        }
        self.contexts.validate_terms(query).await?;
        let rows:Vec<String>=sqlx::query_scalar("SELECT c.raw FROM credential c JOIN nuts_registry r ON r.credential_id=c.id WHERE $1=1 OR EXISTS(SELECT 1 FROM nuts_trust t WHERE t.credential_type=c.type AND t.issuer=c.issuer AND t.trusted=1) ORDER BY c.id").bind(i32::from(allow_untrusted)).fetch_all(self.db.pool()).instrument(self.db.sql_span("SELECT")).await?;
        let mut result = Vec::new();
        for row in rows {
            let c = Credential::stored(&row)?;
            if c.valid_at(now()) && matches_query(&c.document, query) && !self.revoked(&c).await? {
                result.push(c)
            }
        }
        Ok(result)
    }
    pub async fn results(&self, credentials: Vec<Credential>) -> Result<Value> {
        let mut entries = Vec::with_capacity(credentials.len());
        for c in credentials {
            let mut item = json!({"verifiableCredential":c.raw});
            if self.revoked(&c).await? {
                let date:Option<i64>=sqlx::query_scalar("SELECT CAST(created_at AS BIGINT) FROM status_list_entry WHERE credential_id=$1 LIMIT 1").bind(&c.id).fetch_optional(self.db.pool()).await?;
                item["revocation"] = json!({"subject":c.id,"issuer":c.issuer,"reason":"revocation","date":timestamp(date.unwrap_or_default())?});
            }
            entries.push(item);
        }
        Ok(json!({"verifiableCredentials":entries}))
    }
}
fn matches_query(value: &Value, query: &Value) -> bool {
    if let Some(list) = query.as_array() {
        return list.iter().all(|q| matches_query(value, q));
    }
    if let Some(list) = value.as_array() {
        return list.iter().any(|v| matches_query(v, query));
    }
    match query {
        Value::Object(o) => o
            .iter()
            .all(|(k, q)| k == "@context" || value.get(k).is_some_and(|v| matches_query(v, q))),
        Value::String(s) => s.strip_suffix('*').map_or_else(
            || value == query,
            |prefix| value.as_str().is_some_and(|v| v.starts_with(prefix)),
        ),
        _ => value == query,
    }
}
