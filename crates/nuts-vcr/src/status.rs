//! StatusList2021 uses the high bit first. Issuer row locking serializes
//! index allocation across worker processes. An unused index is never reused.
use crate::{Credential, Vcr, field, has, id, ld, raw_string};
use flate2::{Compression, read::GzDecoder, write::GzEncoder};
use nuts_core::{Cacheable, Error, Result, b64, now, timestamp, unb64, values};
use nuts_crypto::strict_json;
use serde_json::{Value, json};
use std::{
    io::{Read, Write},
    time::Duration,
};
use url::Url;

const BYTES: usize = 16 * 1024;
const CAPACITY: i64 = BYTES as i64 * 8;
const EXPANSION_LIMIT: usize = 256 * 1024;
fn invalid() -> Error {
    Error::invalid("invalid credential status list")
}
fn missing() -> Error {
    Error::missing("status list not found")
}
pub struct Entry<'a> {
    url: &'a str,
    index: usize,
}
impl<'a> Entry<'a> {
    pub fn parse(entry: &'a Value) -> Result<Self> {
        let url = field(entry, "statusListCredential")?;
        let index = field(entry, "statusListIndex")?;
        if entry["type"] != "StatusList2021Entry"
            || entry["statusPurpose"] != "revocation"
            || field(entry, "id")? == url
            || !matches!(Url::parse(url)?.scheme(), "https" | "http")
            || url.len() > 2048
            || !index.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(invalid());
        }
        let index = index.parse::<usize>().map_err(|_| invalid())?;
        if index >= EXPANSION_LIMIT * 8 {
            return Err(invalid());
        }
        Ok(Self { url, index })
    }
}
pub(crate) struct List {
    issuer: String,
    expires: i64,
    bits: Vec<u8>,
}
fn encode(bits: &[u8]) -> Result<String> {
    let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
    gz.write_all(bits)?;
    Ok(b64(gz.finish()?))
}
fn expand(encoded: &str) -> Result<Vec<u8>> {
    if encoded.len() > 2 * EXPANSION_LIMIT {
        return Err(invalid());
    }
    let bytes = unb64(encoded.trim_end_matches('='))?;
    let mut expanded = Vec::with_capacity(BYTES);
    GzDecoder::new(bytes.as_slice())
        .take((EXPANSION_LIMIT + 1) as u64)
        .read_to_end(&mut expanded)
        .map_err(|_| invalid())?;
    if !(BYTES..=EXPANSION_LIMIT).contains(&expanded.len()) {
        return Err(invalid());
    }
    Ok(expanded)
}
fn bit(bits: &[u8], index: usize) -> Result<bool> {
    let byte = bits.get(index / 8).ok_or_else(invalid)?;
    Ok(byte & (0x80 >> (index % 8)) != 0)
}
impl Vcr {
    pub(crate) async fn allocate_status(&self, issuer: &str) -> Result<Value> {
        let mut tx = self.db.begin().await?;
        // Portable row lock. SQLite uses BEGIN IMMEDIATE and Postgres
        // acquires an exclusive lock on this issuer, including page one.
        let locked = sqlx::query("UPDATE did SET subject=subject WHERE id=$1")
            .bind(issuer)
            .execute(&mut *tx)
            .await?;
        if locked.rows_affected() != 1 {
            return Err(missing());
        }
        let row:Option<(i64,i64)>=sqlx::query_as("SELECT CAST(page AS BIGINT),CAST(last_issued_index AS BIGINT) FROM status_list WHERE issuer=$1 ORDER BY page DESC LIMIT 1")
            .bind(issuer).fetch_optional(&mut *tx).await?;
        let (page, index) = match row {
            Some((page, last)) if last < CAPACITY - 1 => (page, last + 1),
            Some((page, _)) => (page + 1, 0),
            None => (1, 0),
        };
        let url = format!("{}/statuslist/{issuer}/{page}", self.base);
        sqlx::query("INSERT INTO status_list(subject_id,issuer,page,last_issued_index) VALUES($1,$2,$3,$4) ON CONFLICT(subject_id) DO UPDATE SET last_issued_index=excluded.last_issued_index")
            .bind(&url).bind(issuer).bind(page).bind(index).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(
            json!({"id":format!("{url}#{index}"),"type":"StatusList2021Entry","statusListCredential":url,"statusListIndex":index.to_string(),"statusPurpose":"revocation"}),
        )
    }
    pub async fn revoke(&self, credential_id: &str) -> Result<()> {
        if !credential_id.starts_with("did:") {
            return Err(Error::invalid("invalid credential ID"));
        }
        let c = self.issued(credential_id).await?;
        let entry = Entry::parse(
            values(&c.document["credentialStatus"])
                .first()
                .ok_or_else(|| Error::invalid("credential contains no (relevant) status"))?,
        )?;
        let mut tx = self.db.begin().await?;
        let locked=sqlx::query("UPDATE status_list SET last_issued_index=last_issued_index WHERE subject_id=$1 AND issuer=$2 AND last_issued_index>=$3")
            .bind(entry.url).bind(&c.issuer).bind(entry.index as i64).execute(&mut *tx).await?;
        if locked.rows_affected() != 1 {
            return Err(missing());
        }
        let inserted = sqlx::query("INSERT INTO status_list_entry(status_list_credential,status_list_index,credential_id,created_at) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING")
            .bind(entry.url).bind(entry.index as i64).bind(credential_id).bind(now()).execute(&mut *tx).await?;
        if inserted.rows_affected() != 1 {
            return Err(Error::conflict("credential is revoked"));
        }
        sqlx::query("DELETE FROM status_list_credential WHERE subject_id=$1")
            .bind(entry.url)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        self.http.invalidate_public::<List>(entry.url).await;
        Ok(())
    }
    pub async fn status_list(&self, issuer: &str, page: i64) -> Result<Value> {
        if page <= 0 {
            return Err(missing());
        }
        let url = format!("{}/statuslist/{issuer}/{page}", self.base);
        let cached: Option<String> = sqlx::query_scalar(
            "SELECT raw FROM status_list_credential WHERE subject_id=$1 AND expires>$2",
        )
        .bind(&url)
        .bind(now() + 21600)
        .fetch_optional(self.db.pool())
        .await?;
        if let Some(raw) = cached {
            return crate::parse_raw(&raw);
        }
        let signer = self.vdr.signer(issuer).await?;
        let mut tx = self.db.begin().await?;
        let locked=sqlx::query("UPDATE status_list SET last_issued_index=last_issued_index WHERE subject_id=$1 AND issuer=$2")
            .bind(&url).bind(issuer).execute(&mut *tx).await?;
        if locked.rows_affected() != 1 {
            return Err(missing());
        }
        let mut bits = vec![0u8; BYTES];
        let rows:Vec<i64>=sqlx::query_scalar("SELECT CAST(status_list_index AS BIGINT) FROM status_list_entry WHERE status_list_credential=$1").bind(&url).fetch_all(&mut *tx).await?;
        for index in rows {
            if !(0..CAPACITY).contains(&index) {
                return Err(invalid());
            }
            bits[index as usize / 8] |= 0x80 >> (index % 8);
        }
        let encoded = encode(&bits)?;
        let issued = now();
        let expires = issued + 86400;
        let unsigned = json!({"@context":[ld::VC,ld::STATUS],"type":["VerifiableCredential","StatusList2021Credential"],
            "issuer":issuer,"issuanceDate":timestamp(issued)?,"expirationDate":timestamp(expires)?,"id":id(issuer),
            "credentialSubject":[{"id":url,"type":"StatusList2021","encodedList":encoded,"statusPurpose":"revocation"}]});
        let mut signed = self
            .contexts
            .sign(unsigned, &signer, json!({"created":timestamp(issued)?}))
            .await?;
        signed["proof"] = json!([signed["proof"]]);
        sqlx::query("INSERT INTO status_list_credential(subject_id,status_purpose,bitstring,created_at,expires,raw) VALUES($1,'revocation',$2,$3,$4,$5) ON CONFLICT(subject_id) DO UPDATE SET bitstring=excluded.bitstring,created_at=excluded.created_at,expires=excluded.expires,raw=excluded.raw")
            .bind(&url).bind(encoded).bind(issued).bind(expires).bind(raw_string(&signed)?).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(signed)
    }
    async fn download_list(&self, url: &str) -> Result<Cacheable<List>> {
        let reply = self.http.get(url).await?.success()?;
        let raw = if reply.body.starts_with(b"ey") {
            Value::String(String::from_utf8(reply.body.to_vec()).map_err(|_| invalid())?)
        } else {
            strict_json(&reply.body)?
        };
        let vc = self.authenticate_credential(&raw, now()).await?;
        if vc.kind != "StatusList2021Credential"
            || vc.subject != url
            || !has(&vc.document, "@context", ld::STATUS)
            || vc.document.get("credentialStatus").is_some()
            || vc.subject_data()["type"] != "StatusList2021"
            || vc.subject_data()["statusPurpose"] != "revocation"
        {
            return Err(invalid());
        }
        let data = field(vc.subject_data(), "encodedList")?.to_owned();
        let bits = tokio::task::spawn_blocking(move || expand(&data))
            .await
            .map_err(|_| invalid())??;
        let expires = vc.expires.unwrap_or_else(|| now() + 60);
        let lifetime = Duration::from_secs(expires.saturating_sub(now()).clamp(0, 60) as u64);
        let weight = bits.capacity() + vc.issuer.len();
        Ok(reply.public(
            List {
                issuer: vc.issuer,
                bits,
                expires,
            },
            weight,
            lifetime,
        ))
    }
    pub async fn revoked(&self, c: &Credential) -> Result<bool> {
        for status in values(&c.document["credentialStatus"]) {
            let entry = Entry::parse(status)?;
            if entry
                .url
                .strip_prefix(self.base.as_ref())
                .is_some_and(|s| s.starts_with("/statuslist/"))
            {
                let row:Option<(String,i64,Option<String>)>=sqlx::query_as("SELECT l.issuer,CAST(l.last_issued_index AS BIGINT),e.credential_id FROM status_list l LEFT JOIN status_list_entry e ON e.status_list_credential=l.subject_id AND e.status_list_index=$1 WHERE l.subject_id=$2")
                    .bind(entry.index as i64).bind(entry.url).fetch_optional(self.db.pool()).await?;
                let (issuer, max, revoked) = row.ok_or_else(missing)?;
                if issuer != c.issuer || entry.index as i64 > max {
                    return Err(invalid());
                }
                if revoked.is_some() {
                    return Ok(true);
                }
            } else {
                let list = self
                    .http
                    .public_resource(entry.url, self.download_list(entry.url))
                    .await?;
                if list.expires <= now() {
                    self.http.invalidate_public::<List>(entry.url).await;
                    return Err(invalid());
                }
                if list.issuer != c.issuer {
                    return Err(invalid());
                }
                if bit(&list.bits, entry.index)? {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_gzip_and_big_endian_bits() {
        let mut bits = vec![0; BYTES];
        bits[0] = 0x81;
        bits[1] = 0x40;
        let decoded = expand(&encode(&bits).unwrap()).unwrap();
        for index in 0..16 {
            assert_eq!(bit(&decoded, index).unwrap(), matches!(index, 0 | 7 | 9))
        }
        assert!(bit(&decoded, BYTES * 8).is_err());
        assert!(expand(&encode(&[0; 2]).unwrap()).is_err());
        let oversized = encode(&vec![0; EXPANSION_LIMIT + 1]).unwrap();
        assert!(expand(&oversized).is_err());
    }
}
