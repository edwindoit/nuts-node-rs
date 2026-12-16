use super::{Delta, Discovery, MAX_DELTA, MAX_VP, REGISTRATION, RETRACTION, Service, invalid};
use futures::{StreamExt, TryStreamExt, stream};
use nuts_core::{Error, Result, now, random_token, timestamp};
use nuts_crypto::strict_json;
use reqwest::{Method, RequestBuilder, StatusCode};
use serde_json::{Value, json};
use std::time::Duration;
use tokio::time::{MissedTickBehavior, interval};
use url::Position;

fn failed() -> Error {
    Error::precondition(
        "registration of Verifiable Presentation on remote Discovery Service failed",
    )
}

// A queued claim consumes part of its lease before the caller can start.
// The database records whole seconds. Leave a second for clock rounding.
fn publish_budget(expires: i64, at: i64) -> Duration {
    Duration::from_secs((expires - at - 1).clamp(0, 30) as u64)
}

#[test]
fn delayed_claim_shortens_publication_budget() {
    let expires = 100 + 45;
    assert_eq!(publish_budget(expires, 100), Duration::from_secs(30));
    assert_eq!(publish_budget(expires, 120), Duration::from_secs(24));
    assert!(publish_budget(expires, 144).is_zero());
    assert!(publish_budget(expires, 146).is_zero());
}

impl Discovery {
    fn request(&self, s: &Service, method: Method) -> Result<RequestBuilder> {
        let host = &s.endpoint[Position::BeforeHost..Position::AfterPort];
        Ok(self
            .0
            .http
            .request(method, s.endpoint.as_str())?
            .header("X-Forwarded-Host", host)
            .header("X-Nuts-Discovery-Forwarded", "1"))
    }
    pub(super) async fn publish(&self, s: &Service, raw: &Value) -> Result<()> {
        if raw.as_str().is_none_or(|t| t.len() > MAX_VP) {
            return Err(invalid());
        }
        let result = self
            .0
            .http
            .send(self.request(s, Method::POST)?.json(raw))
            .await?;
        match result.status {
            StatusCode::CREATED => Ok(()),
            StatusCode::BAD_REQUEST => Err(invalid()),
            _ => Err(Error::upstream("discovery server rejected registration")),
        }
    }

    pub(super) async fn fetch(&self, s: &Service, after: i64) -> Result<Delta> {
        let req = self.request(s, Method::GET)?.query(&[("timestamp", after)]);
        let result = self.0.http.send_bounded(req, MAX_DELTA).await?.success()?;
        let delta: Delta = serde_json::from_value(strict_json(&result.body)?)?;
        if delta.seed.len() > 36
            || (delta.timestamp > 0 && delta.seed.is_empty())
            || !(0..=i32::MAX as i64).contains(&delta.timestamp)
            || delta.entries.len() > 8192
            || delta
                .entries
                .iter()
                .any(|(t, v)| *t <= after || *t > delta.timestamp || v.len() > MAX_VP)
        {
            return Err(Error::upstream("invalid discovery delta"));
        }
        Ok(delta)
    }

    /// Validate the whole page before committing the cursor. A failed or partial
    /// download is retried, and a new seed is always read from the beginning.
    pub(super) async fn sync(&self, s: &Service) -> Result<()> {
        if s.served {
            return Ok(());
        }
        let _poll = s.polling.lock().await;
        let _page = self
            .0
            .sync_slots
            .acquire()
            .await
            .map_err(|_| Error::internal())?;
        let prior = self.cursor(s).await?;
        let mut page = self.fetch(s, prior.1).await?;
        if page.seed == prior.0 {
            if page.timestamp < prior.1 {
                return Err(Error::upstream("discovery clock moved backwards"));
            }
            if page.timestamp == prior.1 {
                return Ok(());
            }
        } else if prior.1 > 0 {
            page = self.fetch(s, 0).await?;
        }
        let records = stream::iter(page.entries.into_iter().map(|(when, raw)| async move {
            self.verify(s, Value::String(raw))
                .await
                .map(|vp| (when, vp))
        }))
        .buffered(8)
        .try_collect::<Vec<_>>()
        .await?;
        self.apply(s, prior, &page.seed, page.timestamp, records)
            .await
    }

    async fn build(
        &self,
        s: &Service,
        did: &str,
        parameters: Value,
        target: Option<&str>,
    ) -> Result<Value> {
        if !s.accepts(did) {
            return Err(failed());
        }
        let mut lifetime = (s.max_lifetime - 1).max(1);
        let mut options =
            json!({"format":"jwt_vp","includeHolder":true,"domain":s.id,"nonce":random_token()});
        let selected = if let Some(target) = target {
            options["type"] = RETRACTION.into();
            options["additionalClaims"] = json!({"retract_jti":target});
            vec![]
        } else {
            let mut candidates = self.0.vcr.wallet(did, true).await?;
            candidates.push(self.0.vcr.self_attested(did, REGISTRATION, parameters)?);
            let chosen = s.definition.select(&candidates)?.credentials(&candidates)?;
            for c in &chosen {
                if let Some(expiry) = c.expires {
                    lifetime = lifetime.min(expiry - now())
                }
            }
            chosen
        };
        options["expires"] = timestamp(now() + lifetime)?.into();
        self.0.vcr.present(did, &selected, &options).await
    }
    /// Serialize side effects per service and subject across replicas. Never
    /// keep a connection or SQL transaction open during a remote request.
    /// The random owner marker prevents a late release of someone else's lease.
    async fn publish_exclusive(
        &self,
        s: &Service,
        subject: &str,
        scheduled: bool,
        work: impl Future<Output = Result<()>>,
    ) -> Result<()> {
        const LEASE: &str = "discovery.publisher";
        let key = format!("{}:{}:{subject}", s.id.len(), s.id);
        let owner = random_token();
        let db = &self.0.db;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let mut delay = Duration::from_millis(20);
        let expires = loop {
            let expires = now() + 45;
            if db.claim(LEASE, &key, &owner, expires).await? {
                break expires;
            }
            if scheduled {
                return Ok(());
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(Error::conflict("discovery update in progress"));
            }
            tokio::time::sleep(delay).await;
            delay = (delay * 2).min(Duration::from_millis(200));
        };
        let budget = publish_budget(expires, now());
        let result = if budget.is_zero() {
            Err(failed())
        } else {
            tokio::time::timeout(budget, work)
                .await
                .unwrap_or_else(|_| Err(failed()))
        };
        if !db.transition(LEASE, &key, &owner, None).await? {
            return Err(failed());
        }
        result
    }
    async fn activate_locked(
        &self,
        s: &Service,
        subject: &str,
        did: &str,
        params: Value,
    ) -> Result<()> {
        let vp = self
            .build(s, did, params.clone(), None)
            .await
            .map_err(|_| failed())?;
        let inspected = self.verify(s, vp).await.map_err(|_| failed())?;
        let remaining = inspected.expires - now();
        if s.served {
            self.store_server(s, inspected)
                .await
                .map_err(|_| failed())?;
        } else {
            self.publish(s, &inspected.vp.raw)
                .await
                .map_err(|_| failed())?;
        }
        let next = now() + (remaining * 45 / 100).max(1);
        let mut tx = self.0.db.begin().await?;
        sqlx::query("INSERT INTO discovery_presentation_refresh(service_id,subject_id,parameters,next_refresh)
            VALUES($1,$2,$3,$4) ON CONFLICT(service_id,subject_id) DO UPDATE SET parameters=excluded.parameters,next_refresh=excluded.next_refresh")
            .bind(&s.id).bind(subject).bind(params.to_string()).bind(next).execute(&mut *tx).await?;
        sqlx::query(
            "DELETE FROM discovery_presentation_error WHERE service_id=$1 AND subject_id=$2",
        )
        .bind(&s.id)
        .bind(subject)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }
    pub(super) async fn activate(
        &self,
        s: &Service,
        subject: &str,
        mut params: Value,
    ) -> Result<()> {
        let did = self.0.vcr.vdr.subject_did(subject).await?;
        params
            .as_object_mut()
            .ok_or_else(|| Error::invalid("invalid registration parameters"))?
            .entry("authServerURL")
            .or_insert_with(|| format!("{}/oauth2/{subject}", self.0.base).into());
        if serde_json::to_vec(&params)?.len() > MAX_VP {
            return Err(Error::invalid("discovery parameters too large"));
        }
        self.publish_exclusive(
            s,
            subject,
            false,
            self.activate_locked(s, subject, &did, params),
        )
        .await?;
        if self.sync(s).await.is_err() {
            tracing::warn!("registered, local discovery sync requires retry")
        }
        Ok(())
    }
    async fn forget(&self, s: &Service, subject: &str) -> Result<()> {
        sqlx::query(
            "DELETE FROM discovery_presentation_refresh WHERE service_id=$1 AND subject_id=$2",
        )
        .bind(&s.id)
        .bind(subject)
        .execute(self.0.db.write_pool())
        .await?;
        Ok(())
    }
    pub(super) async fn deactivate(&self, s: &Service, subject: &str) -> Result<()> {
        self.publish_exclusive(s, subject, false, self.deactivate_locked(s, subject))
            .await
    }
    async fn deactivate_locked(&self, s: &Service, subject: &str) -> Result<()> {
        let did = self.0.vcr.vdr.subject_did(subject).await?;
        self.forget(s, subject).await?;
        if !s.accepts(&did) {
            return Err(failed());
        }
        if !s.served && self.sync(s).await.is_err() {
            return Err(failed());
        }
        if let Some((id, _)) = self.current(s, &did).await? {
            let vp = self
                .build(s, &did, Value::Null, Some(&id))
                .await
                .map_err(|_| failed())?;
            self.register(s, vp).await.map_err(|_| failed())?;
            if self.sync(s).await.is_err() {
                tracing::warn!("retracted, local discovery sync requires retry")
            }
        }
        Ok(())
    }
    async fn refresh_one(&self, s: &Service, subject: &str) -> Result<()> {
        // The due list is a snapshot. A peer can refresh or remove its row
        // before we take the lease. Re-read under the lease to avoid replay.
        let params: Option<String> = sqlx::query_scalar(
            "SELECT COALESCE(parameters,'{}') FROM discovery_presentation_refresh
            WHERE service_id=$1 AND subject_id=$2 AND next_refresh<=$3",
        )
        .bind(&s.id)
        .bind(subject)
        .bind(now())
        .fetch_optional(self.0.db.pool())
        .await?;
        let Some(params) = params else { return Ok(()) };
        let did = match self.0.vcr.vdr.subject_did(subject).await {
            Ok(did) if s.accepts(&did) => did,
            Ok(_)
            | Err(Error {
                status: StatusCode::NOT_FOUND,
                ..
            }) => {
                return self.forget(s, subject).await;
            }
            Err(e) => return Err(e),
        };
        let parameters = serde_json::from_str(&params)?;
        if self
            .activate_locked(s, subject, &did, parameters)
            .await
            .is_err()
        {
            let mut tx = self.0.db.begin().await?;
            sqlx::query("INSERT INTO discovery_presentation_error(service_id,subject_id,error,last_occurrence)
                VALUES($1,$2,$3,$4) ON CONFLICT(service_id,subject_id) DO UPDATE SET error=excluded.error,last_occurrence=excluded.last_occurrence")
                .bind(&s.id).bind(subject).bind("failed to refresh Verifiable Presentation").bind(now()).execute(&mut *tx).await?;
            sqlx::query("UPDATE discovery_presentation_refresh SET next_refresh=$1 WHERE service_id=$2 AND subject_id=$3")
                .bind(now()+1).bind(&s.id).bind(subject).execute(&mut *tx).await?;
            tx.commit().await?;
        }
        Ok(())
    }
    async fn refresh(&self, s: &Service) -> Result<()> {
        let due: Vec<String> = sqlx::query_scalar(
            "SELECT subject_id FROM discovery_presentation_refresh
            WHERE service_id=$1 AND next_refresh<=$2 ORDER BY next_refresh,subject_id LIMIT 256",
        )
        .bind(&s.id)
        .bind(now())
        .fetch_all(self.0.db.pool())
        .await?;
        // Drain all started work so one error cannot strand a peer's lease.
        stream::iter(due)
            .map(|subject| async move {
                let _slot = self
                    .0
                    .publish_slots
                    .acquire()
                    .await
                    .map_err(|_| Error::internal())?;
                self.publish_exclusive(s, &subject, true, self.refresh_one(s, &subject))
                    .await
            })
            .buffer_unordered(4)
            .collect::<Vec<_>>()
            .await
            .into_iter()
            .collect()
    }
    async fn validate_record(
        &self,
        s: &Service,
        id: &str,
        raw: String,
        previous: i64,
    ) -> Result<()> {
        match self.verify(s, raw.into()).await {
            Err(e) if e.is_revoked() => {
                // Preserve the replay marker until the original proof expires.
                sqlx::query("DELETE FROM discovery_presentation WHERE id=$1")
                    .bind(id)
                    .execute(self.0.db.write_pool())
                    .await?;
            }
            Err(_) if previous != 0 => {
                sqlx::query("UPDATE discovery_presentation SET validated=0 WHERE id=$1")
                    .bind(id)
                    .execute(self.0.db.write_pool())
                    .await?;
            }
            Ok(_) if previous == 0 => self.restore_validity(s, id).await?,
            _ => {}
        }
        Ok(())
    }
    pub(super) async fn revalidate(&self, s: &Service) -> Result<()> {
        let mut cursor = String::new();
        loop {
            let rows: Vec<(String, String, i64)> = sqlx::query_as(
                "SELECT id,presentation_raw,CAST(validated AS BIGINT) FROM discovery_presentation
                WHERE service_id=$1 AND id>$2 AND presentation_expiration>$3 ORDER BY id LIMIT 64",
            )
            .bind(&s.id)
            .bind(&cursor)
            .bind(now())
            .fetch_all(self.0.db.pool())
            .await?;
            let Some((last, _, _)) = rows.last() else {
                return Ok(());
            };
            cursor.clone_from(last);
            stream::iter(rows)
                .map(|(id, raw, previous)| async move {
                    self.validate_record(s, &id, raw, previous).await
                })
                .buffer_unordered(4)
                .try_collect::<()>()
                .await?;
        }
    }

    fn clock(&self) -> tokio::time::Interval {
        let mut clock = interval(self.0.interval.max(Duration::from_millis(50)));
        clock.set_missed_tick_behavior(MissedTickBehavior::Skip);
        clock
    }
    async fn service_loop(&self, service: &Service) {
        let mut clock = self.clock();
        loop {
            clock.tick().await;
            if self.refresh(service).await.is_err() {
                tracing::warn!("discovery refresh failed")
            }
            if self.sync(service).await.is_err() {
                tracing::warn!("discovery sync failed")
            }
            if self.revalidate(service).await.is_err() {
                tracing::warn!("discovery revalidation failed")
            }
        }
    }
    pub async fn maintain(self) {
        if self.0.services.is_empty() || self.0.interval.is_zero() {
            return;
        }
        // One cancellable timer per configured service. Slow peers cannot
        // hold up the pruning timer or every subsequent service in ID order.
        // Global semaphores bound simultaneous page downloads and validations.
        let services =
            futures::future::join_all(self.0.services.values().map(|s| self.service_loop(s)));
        let cleanup = async {
            let mut clock = self.clock();
            loop {
                clock.tick().await;
                if self.prune().await.is_err() {
                    tracing::warn!("discovery pruning failed")
                }
            }
        };
        tokio::join!(services, cleanup);
    }
}
