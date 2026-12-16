use crate::{Credential, Vcr, parse_raw, raw_string};
use futures::TryStreamExt;
use nuts_core::{Error, Result, now, timestamp};
use nuts_storage::Tx;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use tracing::Instrument;

const MAX_RESULT_BYTES: usize = 20 * 1024 * 1024;
const MAX_CREDENTIALS: usize = 16_384;

/// Limit both wire data and per-item metadata before materializing large
/// wallet, issuer or distributed registry responses.
#[derive(Default)]
pub(super) struct ResultBudget {
    bytes: usize,
    count: usize,
}
impl ResultBudget {
    pub fn charge(&mut self, len: usize) -> Result<()> {
        self.bytes = self.bytes.saturating_add(len);
        self.count += 1;
        if self.bytes > MAX_RESULT_BYTES || self.count > MAX_CREDENTIALS {
            return Err(Error::invalid("too many credentials, narrow the query"));
        }
        Ok(())
    }
}
pub(super) fn entry(raw: Value, revocation: Option<Value>) -> Value {
    let mut item = serde_json::Map::new();
    item.insert("verifiableCredential".into(), raw);
    if let Some(revocation) = revocation {
        item.insert("revocation".into(), revocation);
    }
    Value::Object(item)
}
pub(super) fn results(entries: Vec<Value>) -> Value {
    let mut response = serde_json::Map::new();
    response.insert("verifiableCredentials".into(), Value::Array(entries));
    Value::Object(response)
}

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
        // The pinned SQL schema limits persisted identifiers. Stateless
        // verification can use longer self-describing DIDs, including RSA.
        if self.id.len() > 415
            || self.issuer.len() > 370
            || self.subject.len() > 370
            || self.kind.len() > 100
            || nuts_vdr::parse_did(&self.subject).is_err()
        {
            return Err(Error::invalid("credential does not fit the v6 SQL schema"));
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
        let terms = if distributed {
            Some(self.contexts.registry_terms(&c.document, false).await?)
        } else {
            None
        };
        let mut tx = self.db.begin().await?;
        c.persist(&mut tx).await?;
        // Registry-delivered authorization credentials are never selected for presentation.
        if !distributed || c.kind != "NutsAuthorizationCredential" {
            sqlx::query("INSERT INTO wallet_credential(credential_id,holder_did) VALUES($1,$2) ON CONFLICT DO NOTHING")
            .bind(&c.id).bind(holder).execute(&mut *tx).await?;
        }
        if let Some(terms) = terms {
            terms.register(&mut tx, &c.id).await?;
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
        let mut budget = ResultBudget::default();
        let mut records = Vec::new();
        // Drain the bounded result before any nested status lookups. A
        // :memory: database has only one connection.
        async {
            let mut rows = sqlx::query_scalar::<_, String>(
                "SELECT c.raw FROM credential c JOIN wallet_credential w ON c.id=w.credential_id
                 WHERE w.holder_did=$1 ORDER BY c.id",
            )
            .bind(holder)
            .fetch(self.db.pool());
            while let Some(raw) = rows.try_next().await? {
                budget.charge(raw.len())?;
                let credential = Credential::stored(&raw)?;
                if credential.subject != holder {
                    return Err(Error::internal());
                }
                records.push(credential);
            }
            Ok(())
        }
        .instrument(self.db.sql_span("SELECT"))
        .await?;
        if !valid_only {
            return Ok(records);
        }
        let mut result = Vec::with_capacity(records.len());
        let at = now();
        for c in records {
            if c.valid_at(at) && !self.revoked(&c).await.unwrap_or(true) {
                result.push(c)
            }
        }
        Ok(result)
    }
    pub(super) async fn search_wallet(&self, holder: &str) -> Result<Value> {
        let records = self.wallet(holder, false).await?;
        let mut entries = Vec::with_capacity(records.len());
        for c in records {
            // vcr/verifier.GetRevocation knows the bit, but has no reason
            // or revocation time. A Go zero time is part of the v2 response.
            let revocation = self
                .revoked(&c)
                .await?
                .then(|| json!({"subject":c.id, "issuer":c.issuer, "date":"0001-01-01T00:00:00Z"}));
            entries.push(entry(c.raw, revocation));
        }
        Ok(results(entries))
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
    pub(super) async fn search_issued(
        &self,
        issuer: &str,
        kind: &str,
        subject: Option<&str>,
    ) -> Result<Value> {
        if !issuer.starts_with("did:") || kind.is_empty() {
            return Err(Error::invalid("missing issuer or credential type"));
        }
        // All issued entries are local. One indexed statement captures both
        // the immutable credential and revocation state at the same instant.
        let mut budget = ResultBudget::default();
        let mut entries = Vec::new();
        async {
            let mut rows = sqlx::query_as::<_, (String, String, i64)>(
                "SELECT c.id, c.raw, CAST(CASE WHEN EXISTS(
                    SELECT 1 FROM status_list_entry s WHERE s.credential_id=c.id
                 ) THEN 1 ELSE 0 END AS BIGINT)
                 FROM credential c JOIN issued_credential i ON i.id=c.id
                 WHERE c.issuer=$1 AND c.type=$2 AND ($3='' OR c.subject_id=$3)
                 ORDER BY c.id",
            )
            .bind(issuer).bind(kind).bind(subject.unwrap_or("")).fetch(self.db.pool());
            while let Some((id,raw,revoked)) = rows.try_next().await? {
                budget.charge(raw.len())?;
                // v6.2.23 maps the unmatched RevokedAt field to Unix zero.
                // Keep the actual time in SQL and the sentinel on the wire.
                let revocation = if revoked != 0 {
                    Some(json!({"subject":id,"issuer":issuer,"reason":"revocation","date":timestamp(0)?}))
                } else {
                    None
                };
                entries.push(entry(parse_raw(&raw)?,revocation));
            }
            Ok::<(), Error>(())
        }.instrument(self.db.sql_span("SELECT")).await?;
        Ok(results(entries))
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn result_budget_limits_data_and_small_records() {
        let mut bytes = ResultBudget::default();
        bytes.charge(MAX_RESULT_BYTES).unwrap();
        assert!(bytes.charge(1).is_err());
        assert!(bytes.charge(usize::MAX).is_err());

        let mut count = ResultBudget::default();
        for _ in 0..MAX_CREDENTIALS {
            count.charge(1).unwrap();
        }
        assert!(count.charge(1).is_err());
    }
}
