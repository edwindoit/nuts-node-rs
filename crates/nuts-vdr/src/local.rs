use crate::{DID_CONTEXT, JWS_CONTEXT, RELATIONS, Resolution, Vdr, add_key, verification_method};
use nuts_core::{Error, Result, field, now, values};
use nuts_crypto::{Algorithm, KeyStore};
use nuts_storage::Tx;
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::io::{self, Write};
use tracing::Instrument;
use uuid::Uuid;

struct Version {
    did: String,
    created: i64,
    number: i64,
    doc: Value,
}
fn subject_missing() -> Error {
    Error::missing("subject not found")
}
fn duplicate() -> Error {
    Error::conflict("could not store DID documents: subject already exists")
}
fn deactivated() -> Error {
    Error::conflict("the DID document has been deactivated")
}

impl Vdr {
    pub async fn subject_did(&self, subject: &str) -> Result<String> {
        sqlx::query_scalar("SELECT id FROM did WHERE subject=$1")
            .bind(subject)
            .fetch_optional(self.db.pool())
            .instrument(self.db.sql_span("SELECT"))
            .await?
            .ok_or_else(subject_missing)
    }
    /// IAM in strict mode requires an active signing document. Keep the
    /// historical subject mapping for administrative reads after deactivation.
    pub async fn active_subject_did(&self, subject: &str) -> Result<String> {
        sqlx::query_scalar(
            "SELECT d.id FROM did d WHERE d.subject=$1 AND EXISTS (
                 SELECT 1 FROM did_document_to_verification_method vm
                 WHERE vm.did_document_id=(
                     SELECT v.id FROM did_document_version v WHERE v.did=d.id
                     ORDER BY v.version DESC LIMIT 1
                 )
             )",
        )
        .bind(subject)
        .fetch_optional(self.db.pool())
        .instrument(self.db.sql_span("SELECT"))
        .await?
        .ok_or_else(subject_missing)
    }
    pub async fn subject_for(&self, did: &str) -> Result<String> {
        sqlx::query_scalar("SELECT subject FROM did WHERE id=$1")
            .bind(did)
            .fetch_optional(self.db.pool())
            .instrument(self.db.sql_span("SELECT"))
            .await?
            .ok_or_else(subject_missing)
    }
    pub async fn subjects(&self) -> Result<Value> {
        let rows: Vec<(String, String)> =
            sqlx::query_as("SELECT subject,id FROM did ORDER BY subject,id")
                .fetch_all(self.db.pool())
                .await?;
        let mut result = json!({});
        for (subject, did) in rows {
            result[subject] = json!([did]);
        }
        Ok(result)
    }
    /// Fetch the already serialized document. Test activity *after* selecting
    /// the latest version, so deactivation never exposes an older live version.
    /// The version and its key links are committed in the same transaction.
    pub(super) async fn public_document(&self, did: &str) -> Result<Option<String>> {
        Ok(sqlx::query_scalar("SELECT latest.raw
             FROM (SELECT id,raw FROM did_document_version WHERE did=$1 ORDER BY version DESC LIMIT 1) latest
             WHERE EXISTS (SELECT 1 FROM did_document_to_verification_method vm WHERE vm.did_document_id=latest.id)")
            .bind(did).fetch_optional(self.db.pool()).instrument(self.db.sql_span("SELECT")).await?)
    }
    pub async fn local(&self, did: &str) -> Result<Resolution> {
        let row:Option<(String,i64,i64)>=sqlx::query_as("SELECT raw,CAST(created_at AS BIGINT),CAST(updated_at AS BIGINT) FROM did_document_version WHERE did=$1 ORDER BY version DESC LIMIT 1")
            .bind(did).fetch_optional(self.db.pool()).instrument(self.db.sql_span("SELECT")).await?;
        let (raw, created, updated) =
            row.ok_or_else(|| Error::missing("DID document not found"))?;
        Resolution::local(
            serde_json::from_str(&raw).map_err(|_| Error::internal())?,
            created,
            updated,
        )
    }
    pub async fn create(&self, name: Option<&str>) -> Result<(String, Value)> {
        let subject = name.map_or_else(|| Uuid::new_v4().to_string(), str::to_owned);
        if subject.is_empty()
            || subject.len() > 370
            || !subject
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
            || matches!(subject.as_str(), "." | "..")
        {
            return Err(Error::invalid(
                "subject creation validation error\ninvalid subject (must follow pattern: ^[a-zA-Z0-9._-]+$)",
            ));
        }
        let did = format!("{}:iam:{}", self.root, Uuid::new_v4());
        if did.len() > 200 {
            return Err(Error::invalid(
                "configured URL creates DID longer than storage limit",
            ));
        }
        let (key_name, public) = self.keys.prepare(Algorithm::P256).await?;
        let method = verification_method(&did, &Uuid::new_v4().to_string(), &public);
        let result = async {
            let mut tx = self.db.begin().await?;
            let inserted = sqlx::query(
                "INSERT INTO did(id,subject) VALUES($1,$2) ON CONFLICT(subject) DO NOTHING",
            )
            .bind(&did)
            .bind(&subject)
            .execute(&mut *tx)
            .await?;
            if inserted.rows_affected() == 0 {
                return Err(duplicate());
            }
            let mut doc = json!({"id":did,"@context":[DID_CONTEXT,JWS_CONTEXT]});
            KeyStore::link(&mut tx, field(&method, "id")?, &key_name).await?;
            add_key(&mut doc, method, &RELATIONS)?;
            let version = Version {
                did,
                created: now(),
                number: 0,
                doc,
            };
            version.save(&mut tx).await?;
            tx.commit().await?;
            Ok((subject, version.doc))
        }
        .await;
        if result.is_err() {
            self.cleanup_unlinked(&key_name).await
        }
        result
    }
    async fn cleanup_unlinked(&self, name: &str) {
        // A commit error does not imply a rollback after a lost connection.
        // Never destroy a key referenced by a transaction that actually committed.
        if let Ok(None) = sqlx::query("SELECT 1 FROM key_reference WHERE key_name=$1")
            .bind(name)
            .fetch_optional(self.db.pool())
            .instrument(self.db.sql_span("SELECT"))
            .await
            && self.keys.discard(name).await.is_err()
        {
            tracing::warn!("failed to remove unlinked private key")
        }
    }
    async fn for_update(&self, tx: &mut Tx, subject: &str) -> Result<Version> {
        let query = if self.db.sqlite() {
            "SELECT id FROM did WHERE subject=$1"
        } else {
            "SELECT id FROM did WHERE subject=$1 FOR UPDATE"
        };
        let did: String = sqlx::query_scalar(query)
            .bind(subject)
            .fetch_optional(&mut **tx)
            .await?
            .ok_or_else(subject_missing)?;
        let (raw,created,number):(String,i64,i64)=sqlx::query_as("SELECT raw,CAST(created_at AS BIGINT),CAST(version AS BIGINT) FROM did_document_version WHERE did=$1 ORDER BY version DESC LIMIT 1").bind(&did).fetch_one(&mut **tx).await?;
        Ok(Version {
            did,
            created,
            number: number + 1,
            doc: serde_json::from_str(&raw).map_err(|_| Error::internal())?,
        })
    }
    pub async fn deactivate(&self, subject: &str) -> Result<()> {
        let mut tx = self.db.begin().await?;
        let mut current = self.for_update(&mut tx, subject).await?;
        for method in values(&current.doc["verificationMethod"]) {
            sqlx::query("DELETE FROM key_reference WHERE kid=$1")
                .bind(field(method, "id")?)
                .execute(&mut *tx)
                .await?;
        }
        current.doc = json!({"id":current.did,"@context":[DID_CONTEXT,JWS_CONTEXT]});
        current.save(&mut tx).await?;
        tx.commit().await?;
        Ok(())
    }
    pub async fn add_method(&self, subject: &str) -> Result<Value> {
        let (name, public) = self.keys.prepare(Algorithm::P256).await?;
        let result = async {
            let mut tx = self.db.begin().await?;
            let mut current = self.for_update(&mut tx, subject).await?;
            current.active()?;
            let method = verification_method(&current.did, &Uuid::new_v4().to_string(), &public);
            KeyStore::link(&mut tx, field(&method, "id")?, &name).await?;
            add_key(&mut current.doc, method.clone(), &RELATIONS)?;
            current.save(&mut tx).await?;
            tx.commit().await?;
            Ok(method)
        }
        .await;
        if result.is_err() {
            self.cleanup_unlinked(&name).await
        }
        result
    }
    pub async fn change_service(
        &self,
        subject: &str,
        old: Option<&str>,
        new: Option<Value>,
    ) -> Result<Option<Value>> {
        let mut tx = self.db.begin().await?;
        let mut current = self.for_update(&mut tx, subject).await?;
        current.active()?;
        let mut services = values(&current.doc["service"]).to_vec();
        if let Some(id) = old {
            // The tag matches a URI's fragment, never its path. A bare
            // string that happens to equal a fragment must not delete it.
            let fragment = id.split_once('#').map_or("", |(_, v)| v);
            services.retain(|v| {
                v["id"]
                    .as_str()
                    .and_then(|id| id.rsplit_once('#'))
                    .is_none_or(|(_, f)| f != fragment)
            });
        }
        let output = if let Some(request) = new {
            let service = service(&current.did, &request)?;
            if services.iter().any(|s| s["id"] == service["id"]) {
                if old.is_some() {
                    return Err(Error::conflict("duplicate service"));
                }
                return Ok(Some(service));
            }
            services.push(service.clone());
            Some(service)
        } else {
            None
        };
        if services.is_empty() {
            current
                .doc
                .as_object_mut()
                .ok_or_else(Error::internal)?
                .remove("service");
        } else {
            current.doc["service"] = Value::Array(services);
        }
        current.save(&mut tx).await?;
        tx.commit().await?;
        Ok(output)
    }
}
impl Version {
    fn active(&self) -> Result<()> {
        if values(&self.doc["verificationMethod"]).is_empty() {
            return Err(deactivated());
        }
        Ok(())
    }
    async fn save(&self, tx: &mut Tx) -> Result<()> {
        let id = Uuid::new_v4().to_string();
        let raw = serde_json::to_string(&self.doc)?;
        if raw.len() > 1024 * 1024 {
            return Err(Error::invalid("DID document too large"));
        }
        sqlx::query("INSERT INTO did_document_version(id,did,created_at,updated_at,version,raw) VALUES ($1,$2,$3,$4,$5,$6)")
            .bind(&id).bind(&self.did).bind(self.created).bind(now()).bind(self.number).bind(raw).execute(&mut **tx).await?;
        for vm in values(&self.doc["verificationMethod"]) {
            let kid = field(vm, "id")?;
            sqlx::query("INSERT INTO did_verification_method(id,key_types,data) VALUES ($1,15,$2) ON CONFLICT(id) DO NOTHING")
                .bind(kid).bind(serde_json::to_string(vm)?).execute(&mut **tx).await?;
            sqlx::query("INSERT INTO did_document_to_verification_method(did_document_id,verification_method_id) VALUES($1,$2)")
                .bind(&id).bind(kid).execute(&mut **tx).await?;
        }
        for item in values(&self.doc["service"]) {
            let sid = field(item, "id")?;
            sqlx::query(
                "INSERT INTO did_service(id,data) VALUES($1,$2) ON CONFLICT(id) DO NOTHING",
            )
            .bind(sid)
            .bind(serde_json::to_string(item)?)
            .execute(&mut **tx)
            .await?;
            sqlx::query(
                "INSERT INTO did_document_to_service(did_document_id,service_id) VALUES($1,$2)",
            )
            .bind(&id)
            .bind(sid)
            .execute(&mut **tx)
            .await?;
        }
        Ok(())
    }
}
/// NewIDForService hashes the tag's encoding/json map representation.
/// Values pass through interface{} and therefore through binary64. Go
/// uses decimal form for [1e-6, 1e21) and keeps the sign of negative zero.
struct ServiceJson;

impl serde_json::ser::Formatter for ServiceJson {
    fn write_u64<W: Write + ?Sized>(&mut self, w: &mut W, value: u64) -> io::Result<()> {
        self.write_f64(w, value as f64)
    }
    fn write_i64<W: Write + ?Sized>(&mut self, w: &mut W, value: i64) -> io::Result<()> {
        self.write_f64(w, value as f64)
    }
    fn write_f64<W: Write + ?Sized>(&mut self, w: &mut W, value: f64) -> io::Result<()> {
        if value == 0.0 && value.is_sign_negative() {
            return w.write_all(b"-0");
        }
        w.write_all(ryu_js::Buffer::new().format_finite(value).as_bytes())
    }
    fn write_string_fragment<W: Write + ?Sized>(
        &mut self,
        w: &mut W,
        text: &str,
    ) -> io::Result<()> {
        let mut start = 0;
        for (i, ch) in text.char_indices() {
            let escape = match ch {
                '&' => b"\\u0026",
                '<' => b"\\u003c",
                '>' => b"\\u003e",
                '\u{2028}' => b"\\u2028",
                '\u{2029}' => b"\\u2029",
                _ => continue,
            };
            w.write_all(&text.as_bytes()[start..i])?;
            w.write_all(escape)?;
            start = i + ch.len_utf8();
        }
        w.write_all(&text.as_bytes()[start..])
    }
}
fn service(did: &str, request: &Value) -> Result<Value> {
    let kind = field(request, "type")?;
    let endpoint = &request["serviceEndpoint"];
    if !(endpoint.is_string() || endpoint.is_array() || endpoint.is_object()) {
        return Err(Error::invalid("invalid serviceEndpoint"));
    }
    let mut result = json!({"id":"","type":kind,"serviceEndpoint":endpoint});
    result.sort_all_objects();
    let mut bytes = Vec::new();
    result.serialize(&mut serde_json::Serializer::with_formatter(
        &mut bytes,
        ServiceJson,
    ))?;
    // Return and store the same numeric values that went into the digest.
    let mut result: Value = serde_json::from_slice(&bytes)?;
    let fragment = bs58::encode(Sha256::digest(bytes)).into_string();
    result["id"] = format!("{did}#{fragment}").into();
    Ok(result)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_go_service_fragment() {
        let result = service(
            "did:web:node",
            &json!({"serviceEndpoint":"https://example.net/","type":"example"}),
        )
        .unwrap();
        assert_eq!(
            result["id"],
            "did:web:node#F5aMwxSZL2zWhFoTpuBvoizQLU7XcNEdQQEy1RV33ut6"
        )
    }
}
