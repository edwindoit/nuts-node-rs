use super::{Delta, Discovery, MAX_DELTA, Registration, Service, invalid};
use futures::TryStreamExt;
use nuts_core::{Error, Result, now, timestamp};
use nuts_storage::Tx;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use uuid::Uuid;

async fn persist(tx: &mut Tx, s: &Service, record: &Registration, when: i64) -> Result<()> {
    let vp = &record.vp;
    if record.expires <= now() {
        return Err(invalid());
    }
    if s.served {
        let fresh=sqlx::query("INSERT INTO nuts_discovery_seen(service_id,holder,jti,expires) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING")
            .bind(&s.id).bind(&vp.holder).bind(&vp.id).bind(record.expires).execute(&mut **tx).await?;
        if fresh.rows_affected() != 1 {
            return Err(Error::invalid("presentation already exists"));
        }
        if let Some(target) = &record.retract {
            let exists:Option<String>=sqlx::query_scalar("SELECT p.id FROM discovery_presentation p
                JOIN nuts_discovery_details d ON d.id=p.id WHERE p.service_id=$1 AND p.credential_subject_id=$2
                AND p.presentation_id=$3 AND p.presentation_expiration>$4 AND d.retracted=0")
                .bind(&s.id).bind(&vp.holder).bind(target).bind(now()).fetch_optional(&mut **tx).await?;
            if exists.is_none() {
                return Err(Error::invalid("retraction references unknown presentation"));
            }
        }
    }
    sqlx::query(
        "DELETE FROM discovery_presentation WHERE service_id=$1 AND credential_subject_id=$2",
    )
    .bind(&s.id)
    .bind(&vp.holder)
    .execute(&mut **tx)
    .await?;
    let id = Uuid::new_v4().to_string();
    sqlx::query("INSERT INTO discovery_presentation(id,service_id,lamport_timestamp,credential_subject_id,presentation_id,presentation_raw,presentation_expiration,validated)
        VALUES($1,$2,$3,$4,$5,$6,$7,1)")
        .bind(&id).bind(&s.id).bind(when).bind(&vp.holder).bind(&vp.id)
        .bind(vp.raw.as_str().ok_or_else(invalid)?).bind(record.expires).execute(&mut **tx).await?;
    sqlx::query(
        "INSERT INTO nuts_discovery_details(id,retracted,fields,parameters) VALUES($1,$2,$3,$4)",
    )
    .bind(&id)
    .bind(i64::from(record.retract.is_some()))
    .bind(record.fields.to_string())
    .bind(record.parameters.to_string())
    .execute(&mut **tx)
    .await?;
    for c in &vp.credentials {
        c.persist(tx).await?;
        sqlx::query("INSERT INTO nuts_discovery_import(id) VALUES($1) ON CONFLICT DO NOTHING")
            .bind(&c.id)
            .execute(&mut **tx)
            .await?;
        sqlx::query(
            "INSERT INTO discovery_credential(id,presentation_id,credential_id) VALUES($1,$2,$3)",
        )
        .bind(Uuid::new_v4().to_string())
        .bind(&id)
        .bind(&c.id)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

impl Discovery {
    /// The service row serializes all writers, including other node processes.
    /// No network calls are made while the transaction is open.
    pub(super) async fn store_server(&self, s: &Service, r: Registration) -> Result<()> {
        let mut tx = self.0.db.begin().await?;
        let when:i64=sqlx::query_scalar("UPDATE discovery_service SET last_lamport_timestamp=last_lamport_timestamp+1,
            seed=COALESCE(NULLIF(seed,''),$1) WHERE id=$2 RETURNING CAST(last_lamport_timestamp AS BIGINT)")
            .bind(Uuid::new_v4().to_string()).bind(&s.id).fetch_one(&mut *tx).await?;
        persist(&mut tx, s, &r, when).await?;
        tx.commit().await?;
        Ok(())
    }

    pub(super) async fn cursor(&self, s: &Service) -> Result<(String, i64)> {
        Ok(sqlx::query_as("SELECT COALESCE(seed,''),CAST(last_lamport_timestamp AS BIGINT) FROM discovery_service WHERE id=$1")
            .bind(&s.id).fetch_one(self.0.db.pool()).await?)
    }

    pub(super) async fn delta(&self, s: &Service, after: i64) -> Result<Delta> {
        let (seed, last) = self.cursor(s).await?;
        let mut result = Delta {
            seed,
            timestamp: last,
            entries: BTreeMap::new(),
        };
        let mut rows=sqlx::query_as::<_,(i64,String)>("SELECT CAST(lamport_timestamp AS BIGINT),presentation_raw FROM discovery_presentation
            WHERE service_id=$1 AND lamport_timestamp>$2 AND lamport_timestamp<=$3 AND validated=1 AND presentation_expiration>$4
            ORDER BY lamport_timestamp").bind(&s.id).bind(after).bind(last).bind(now()).fetch(self.0.db.pool());
        let mut bytes = 128;
        while let Some((t, raw)) = rows.try_next().await? {
            bytes += raw.len() + 32;
            if bytes > MAX_DELTA {
                result.timestamp = *result
                    .entries
                    .keys()
                    .next_back()
                    .ok_or_else(Error::internal)?;
                break;
            }
            result.entries.insert(t, raw);
        }
        Ok(result)
    }

    pub(super) async fn apply(
        &self,
        s: &Service,
        prior: (String, i64),
        seed: &str,
        ts: i64,
        records: Vec<(i64, Registration)>,
    ) -> Result<()> {
        let mut tx = self.0.db.begin().await?;
        let changed=sqlx::query("UPDATE discovery_service SET seed=$1,last_lamport_timestamp=$2 WHERE id=$3 AND COALESCE(seed,'')=$4 AND last_lamport_timestamp=$5")
            .bind(seed).bind(ts).bind(&s.id).bind(&prior.0).bind(prior.1).execute(&mut *tx).await?;
        if changed.rows_affected() != 1 {
            return Err(Error::conflict("discovery cursor changed"));
        }
        if seed != prior.0 {
            sqlx::query("DELETE FROM discovery_presentation WHERE service_id=$1")
                .bind(&s.id)
                .execute(&mut *tx)
                .await?;
        }
        for (when, r) in records {
            persist(&mut tx, s, &r, when).await?
        }
        tx.commit().await?;
        Ok(())
    }

    /// A client may have advanced past a temporary verification failure.
    /// Publish a fresh cursor position when a hidden server record recovers.
    /// A concurrent replacement or second recovery must not advance it twice.
    pub(super) async fn restore_validity(&self, s: &Service, id: &str) -> Result<()> {
        if !s.served {
            sqlx::query(
                "UPDATE discovery_presentation SET validated=1 WHERE id=$1 AND validated=0",
            )
            .bind(id)
            .execute(self.0.db.write_pool())
            .await?;
            return Ok(());
        }
        let mut tx = self.0.db.begin().await?;
        let when: i64 = sqlx::query_scalar(
            "UPDATE discovery_service SET last_lamport_timestamp=last_lamport_timestamp+1
             WHERE id=$1 RETURNING CAST(last_lamport_timestamp AS BIGINT)",
        )
        .bind(&s.id)
        .fetch_one(&mut *tx)
        .await?;
        let change = sqlx::query(
            "UPDATE discovery_presentation SET validated=1,lamport_timestamp=$1
             WHERE id=$2 AND service_id=$3 AND validated=0 AND presentation_expiration>$4",
        )
        .bind(when)
        .bind(id)
        .bind(&s.id)
        .bind(now())
        .execute(&mut *tx)
        .await?;
        if change.rows_affected() == 1 {
            tx.commit().await?;
        }
        Ok(())
    }

    pub(super) async fn prune(&self) -> Result<()> {
        let mut tx = self.0.db.begin().await?;
        sqlx::query("DELETE FROM discovery_presentation WHERE presentation_expiration<=$1")
            .bind(now())
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM nuts_discovery_seen WHERE expires<=$1")
            .bind(now())
            .execute(&mut *tx)
            .await?;
        // Never collect a private wallet, local issuance or distributed registry credential.
        sqlx::query(
            "DELETE FROM credential WHERE id IN (SELECT i.id FROM nuts_discovery_import i
            WHERE NOT EXISTS(SELECT 1 FROM discovery_credential d WHERE d.credential_id=i.id)
              AND NOT EXISTS(SELECT 1 FROM wallet_credential w WHERE w.credential_id=i.id)
              AND NOT EXISTS(SELECT 1 FROM issued_credential c WHERE c.id=i.id)
              AND NOT EXISTS(SELECT 1 FROM nuts_registry r WHERE r.credential_id=i.id))",
        )
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }
    pub(super) async fn current(&self, s: &Service, did: &str) -> Result<Option<(String, String)>> {
        Ok(sqlx::query_as("SELECT p.presentation_id,p.presentation_raw FROM discovery_presentation p JOIN nuts_discovery_details d ON p.id=d.id
            WHERE service_id=$1 AND credential_subject_id=$2 AND presentation_expiration>$3 AND d.retracted=0")
            .bind(&s.id).bind(did).bind(now()).fetch_optional(self.0.db.pool()).await?)
    }
    pub(super) async fn activation(&self, s: &Service, subject: &str, did: &str) -> Result<Value> {
        let row:Option<(String,i64)>=sqlx::query_as("SELECT COALESCE(e.error,''),CAST(COALESCE(e.last_occurrence,0) AS BIGINT)
            FROM discovery_presentation_refresh r LEFT JOIN discovery_presentation_error e
            ON r.service_id=e.service_id AND r.subject_id=e.subject_id WHERE r.service_id=$1 AND r.subject_id=$2")
            .bind(&s.id).bind(subject).fetch_optional(self.0.db.pool()).await?;
        let Some((reason, last)) = row else {
            return Ok(json!({"activated":false}));
        };
        let mut result = json!({"activated":true,"status":"active"});
        if !reason.is_empty() {
            result["status"] = "error".into();
            result["error"] = format!("[{}] {reason}", timestamp(last)?).into();
        }
        if let Some((_, vp)) = self.current(s, did).await? {
            result["vp"] = json!([vp])
        }
        Ok(result)
    }

    pub(super) async fn search(
        &self,
        s: &Service,
        params: BTreeMap<String, String>,
    ) -> Result<Vec<Value>> {
        let (stmt, values) = search_query(params)?;
        let mut query = sqlx::query_as::<_, (String, String, String, String, String)>(&stmt)
            .bind(&s.id)
            .bind(now());
        for v in values {
            query = query.bind(v)
        }
        let mut rows = query.fetch(self.0.db.pool());
        let mut result = vec![];
        let mut size = 0;
        while let Some((id, did, vp, fields, parameters)) = rows.try_next().await? {
            size += vp.len() + fields.len() + parameters.len();
            if size > MAX_DELTA * 2 {
                return Err(Error::invalid(
                    "discovery result too large, narrow the query",
                ));
            }
            let fields: Value = serde_json::from_str(&fields)?;
            let parameters: Value = serde_json::from_str(&parameters)?;
            result.push(json!({"id":id,"credential_subject_id":did,"vp":vp,"fields":fields,"registrationParameters":parameters}));
        }
        Ok(result)
    }
}

/// All properties in a search must belong to the same credential. User input
/// only occurs in bound values. The supported wildcards are leading/trailing *.
fn search_query(params: BTreeMap<String, String>) -> Result<(String, Vec<String>)> {
    let mut stmt = String::from(
        "SELECT p.presentation_id,p.credential_subject_id,p.presentation_raw,d.fields,d.parameters
       FROM discovery_presentation p JOIN nuts_discovery_details d ON d.id=p.id
       WHERE p.service_id=$1 AND p.presentation_expiration>$2 AND p.validated=1 AND d.retracted=0",
    );
    let mut args = Vec::new();
    if params.len() > 32 {
        return Err(Error::invalid("too many search parameters"));
    }
    if !params.is_empty() {
        stmt.push_str(" AND EXISTS (SELECT 1 FROM discovery_credential dc JOIN credential c ON c.id=dc.credential_id WHERE dc.presentation_id=p.id");
        for (key, value) in params {
            if key.is_empty() || key.len() > 100 || value.len() > 4096 {
                return Err(Error::invalid("invalid search filter"));
            }
            let col = match key.as_str() {
                "id" => "c.id",
                "issuer" => "c.issuer",
                "type" => "c.type",
                "credentialSubject.id" => "c.subject_id",
                _ => "prop.value",
            };
            stmt.push_str(" AND ");
            if col == "prop.value" {
                args.push(key);
                stmt.push_str(&format!("EXISTS (SELECT 1 FROM credential_prop prop WHERE prop.credential_id=c.id AND prop.path=${} AND ",args.len()+2));
            }
            stmt.push_str(col);
            if value.trim() == "*" {
                stmt.push_str(" IS NOT NULL")
            } else if value.starts_with('*') || value.ends_with('*') {
                let middle = value.strip_prefix('*').unwrap_or(&value);
                let mut pattern = middle
                    .strip_suffix('*')
                    .unwrap_or(middle)
                    .replace('!', "!!")
                    .replace('%', "!%")
                    .replace('_', "!_");
                if value.starts_with('*') {
                    pattern.insert(0, '%')
                }
                if value.ends_with('*') {
                    pattern.push('%')
                }
                args.push(pattern);
                stmt.push_str(&format!(" LIKE ${} ESCAPE '!'", args.len() + 2));
            } else {
                args.push(value);
                stmt.push_str(&format!("=${}", args.len() + 2));
            }
            if col == "prop.value" {
                stmt.push(')')
            }
        }
        stmt.push(')');
    }
    stmt.push_str(" ORDER BY p.lamport_timestamp");
    Ok((stmt, args))
}
