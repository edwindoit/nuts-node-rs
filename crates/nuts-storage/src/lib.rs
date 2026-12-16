#![forbid(unsafe_code)]
//! SQL persistence for a fresh SQLite or PostgreSQL installation.
//! Both drivers use the same schema and atomic compare-and-set operations.
mod sqlite;
use nuts_core::{Config, Error, Result, digest, now};
use serde::{Serialize, de::DeserializeOwned};
use sqlx::{
    Any, AnyPool, ConnectOptions, Executor, Transaction,
    any::{AnyConnectOptions, AnyPoolOptions},
};
use std::time::Duration;
use tracing::Instrument;

pub type Tx = Transaction<'static, Any>;
const MIGRATIONS: &[&str] = &[
    include_str!("../migrations/001_nuts.sql"),
    include_str!("../migrations/002_runtime.sql"),
    include_str!("../migrations/003_subject.sql"),
    include_str!("../migrations/004_registry.sql"),
    include_str!("../migrations/005_discovery.sql"),
    include_str!("../migrations/006_registry_terms.sql"),
    include_str!("../migrations/007_trust_order.sql"),
];

#[derive(Clone)]
pub struct Store {
    pool: AnyPool,
    writer: Option<AnyPool>,
    sqlite: bool,
}

impl Store {
    pub async fn open(cfg: &Config) -> Result<Self> {
        let dsn = cfg.get("storage.sql.connection");
        let limit = cfg.integer("storage.sql.maxconnections") as u32;
        if dsn.is_empty() {
            Self::connect_pool(
                &sqlite::default_path(&cfg.datadir()).await?,
                limit,
                true,
                false,
            )
            .await
        } else {
            Self::connect(dsn, limit).await
        }
    }
    pub async fn memory() -> Result<Self> {
        Self::connect("sqlite::memory:", 1).await
    }
    pub async fn connect(dsn: &str, limit: u32) -> Result<Self> {
        if let Some(raw) = dsn.strip_prefix("sqlite:") {
            let (normalized, memory) = sqlite::normalize(raw).await?;
            Self::connect_pool(&normalized, limit, true, memory).await
        } else if dsn.starts_with("postgres://") || dsn.starts_with("postgresql://") {
            Self::connect_pool(dsn, limit, false, false).await
        } else {
            Err(Error::invalid("unsupported SQL connection scheme"))
        }
    }
    async fn connect_pool(
        normalized: &str,
        limit: u32,
        sqlite: bool,
        memory: bool,
    ) -> Result<Self> {
        sqlx::any::install_default_drivers();
        let opts = normalized
            .parse::<AnyConnectOptions>()
            .map_err(|_| Error::invalid("invalid SQL configuration"))?
            .disable_statement_logging();
        // SQLite allows a single writer, even in WAL mode. A one-connection
        // pool queues writers fairly, without making worker threads compete
        // through SQLite's busy handler. Never exceed the configured total.
        let limit = if memory { 1 } else { limit.clamp(1, 1024) };
        let split = sqlite && limit > 1;
        let options = move |size, read_only| {
            AnyPoolOptions::new()
                .max_connections(size)
                .min_connections(1)
                // A local SQLite worker has no idle network connection to
                // probe. Avoid a worker round trip on every checkout.
                .test_before_acquire(!sqlite)
                .max_lifetime(None)
                .idle_timeout(None)
                .acquire_timeout(Duration::from_secs(8))
                .after_connect(move |conn, _| {
                    Box::pin(async move {
                        if sqlite {
                            conn.execute("PRAGMA busy_timeout=5000").await?;
                            conn.execute("PRAGMA foreign_keys=ON").await?;
                            if !memory {
                                conn.execute("PRAGMA journal_mode=WAL").await?;
                            }
                            if read_only {
                                conn.execute("PRAGMA query_only=ON").await?;
                            }
                        }
                        Ok(())
                    })
                })
        };
        let writer = if split {
            Some(options(1, false).connect_with(opts.clone()).await?)
        } else {
            None
        };
        let pool = options(limit - u32::from(split), split)
            .connect_with(opts)
            .await?;
        let this = Self {
            pool,
            writer,
            sqlite,
        };
        this.migrate().await?;
        Ok(this)
    }
    /// Use for reads. The dedicated SQLite reader pool rejects mutations.
    pub fn pool(&self) -> &AnyPool {
        &self.pool
    }
    /// Execute a single mutation outside an explicit transaction.
    pub fn write_pool(&self) -> &AnyPool {
        self.writer.as_ref().unwrap_or(&self.pool)
    }
    pub fn connections(&self) -> (u32, usize) {
        let size = self.pool.size() + self.writer.as_ref().map_or(0, AnyPool::size);
        let idle = self.pool.num_idle() + self.writer.as_ref().map_or(0, AnyPool::num_idle);
        (size, idle)
    }
    pub async fn close(&self) {
        if let Some(writer) = &self.writer {
            writer.close().await;
        }
        self.pool.close().await;
    }
    pub fn sqlite(&self) -> bool {
        self.sqlite
    }
    /// Span attributes are static metadata. Do not record SQL, parameters or DSNs.
    pub fn sql_span(&self, operation: &'static str) -> tracing::Span {
        tracing::info_span!(target: "nuts_sql", "sqlx.query", otel.kind = "client",
            db.system.name = if self.sqlite { "sqlite" } else { "postgresql" },
            db.operation.name = operation)
    }
    pub async fn begin(&self) -> Result<Tx> {
        // Reserve a write slot before issuing read-modify-write statements.
        if self.sqlite {
            Ok(self.write_pool().begin_with("BEGIN IMMEDIATE").await?)
        } else {
            Ok(self.pool.begin().await?)
        }
    }
    async fn migrate(&self) -> Result<()> {
        let mut tx = self.begin().await?;
        if !self.sqlite {
            sqlx::query("SELECT pg_advisory_xact_lock(724855663124677)")
                .execute(&mut *tx)
                .await?;
        }
        tx.execute("CREATE TABLE IF NOT EXISTS nuts_schema (version bigint primary key, checksum text not null)").await?;
        let versions: Vec<(i64, String)> =
            sqlx::query_as("SELECT version,checksum FROM nuts_schema ORDER BY version")
                .fetch_all(&mut *tx)
                .await?;
        if versions.len() > MIGRATIONS.len() {
            return Err(Error::invalid("database requires a newer release"));
        }
        for (index, sql) in MIGRATIONS.iter().enumerate() {
            let hash = digest(sql);
            let version = (index + 1) as i64;
            if let Some((id, old)) = versions.get(index) {
                if *id != version || &hash != old {
                    return Err(Error::invalid("database migration checksum mismatch"));
                }
                continue;
            }
            tx.execute(*sql).await?;
            sqlx::query("INSERT INTO nuts_schema(version,checksum) VALUES ($1,$2)")
                .bind(version)
                .bind(hash)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }
    pub async fn healthy(&self) -> bool {
        if let Some(writer) = &self.writer
            && sqlx::query("SELECT 1").execute(writer).await.is_err()
        {
            return false;
        }
        sqlx::query("SELECT 1").execute(&self.pool).await.is_ok()
    }
    pub async fn get<T: DeserializeOwned>(&self, space: &str, key: &str) -> Result<Option<T>> {
        let record: Option<String> =
            sqlx::query_scalar("SELECT payload FROM nuts_kv WHERE namespace=$1 AND name=$2")
                .bind(space)
                .bind(key)
                .fetch_optional(&self.pool)
                .instrument(self.sql_span("SELECT"))
                .await?;
        decode(record)
    }
    pub async fn put<T: Serialize + ?Sized>(
        &self,
        space: &str,
        key: &str,
        value: &T,
    ) -> Result<()> {
        sqlx::query("INSERT INTO nuts_kv (namespace,name,payload) VALUES ($1,$2,$3) ON CONFLICT(namespace,name) DO UPDATE SET payload=excluded.payload,revision=nuts_kv.revision+1")
            .bind(space).bind(key).bind(serde_json::to_string(value)?).execute(self.write_pool()).await?;
        Ok(())
    }
    pub async fn delete(&self, space: &str, key: &str) -> Result<bool> {
        Ok(
            sqlx::query("DELETE FROM nuts_kv WHERE namespace=$1 AND name=$2")
                .bind(space)
                .bind(key)
                .execute(self.write_pool())
                .await?
                .rows_affected()
                > 0,
        )
    }
    /// Insert only when the old record is absent or expired. This is the
    /// linearization point for nonce, DPoP and JWT replay protection.
    pub async fn claim<T: Serialize + ?Sized>(
        &self,
        space: &str,
        key: &str,
        value: &T,
        expires: i64,
    ) -> Result<bool> {
        if key.is_empty() || expires <= now() {
            return Err(Error::invalid("invalid session or expiry"));
        }
        let name = digest(key);
        let payload = serde_json::to_string(value)?;
        // Do not sample the clock before waiting in the writer queue.
        let mut writer = self.write_pool().acquire().await?;
        let current = now();
        if expires <= current {
            return Err(Error::invalid("expired session"));
        }
        let result = sqlx::query(
            "INSERT INTO nuts_session(namespace,name,payload,expires_at) VALUES($1,$2,$3,$4)
             ON CONFLICT(namespace,name) DO UPDATE SET payload=excluded.payload,expires_at=excluded.expires_at
             WHERE nuts_session.expires_at<=$5",
        )
        .bind(space)
        .bind(name)
        .bind(payload)
        .bind(expires)
        .bind(current)
        .execute(&mut *writer)
        .instrument(self.sql_span("INSERT"))
        .await?;
        // Cross-process contention can also delay a write after checkout.
        if expires <= now() {
            return Err(Error::invalid("expired session"));
        }
        Ok(result.rows_affected() == 1)
    }
    pub async fn once(&self, space: &str, key: &str, expires: i64) -> Result<()> {
        if !self.claim(space, key, &(), expires).await? {
            return Err(Error::invalid("jti already used"));
        }
        Ok(())
    }
    pub async fn session<T: DeserializeOwned>(&self, space: &str, key: &str) -> Result<Option<T>> {
        let row: Option<(String, i64)> = sqlx::query_as(
            "SELECT payload,expires_at FROM nuts_session WHERE namespace=$1 AND name=$2 AND expires_at>$3",
        )
        .bind(space)
        .bind(digest(key))
        .bind(now())
        .fetch_optional(&self.pool)
        .instrument(self.sql_span("SELECT"))
        .await?;
        decode_live(row)
    }
    /// Only one consumer can receive an unexpired authorization code.
    pub async fn take<T: DeserializeOwned>(&self, space: &str, key: &str) -> Result<Option<T>> {
        let row: Option<(String, i64)> = sqlx::query_as(
            "DELETE FROM nuts_session WHERE namespace=$1 AND name=$2 AND expires_at>$3
             RETURNING payload,expires_at",
        )
        .bind(space)
        .bind(digest(key))
        .bind(now())
        .fetch_optional(self.write_pool())
        .instrument(self.sql_span("DELETE"))
        .await?;
        decode_live(row)
    }
    /// Atomically advance a live single-use protocol session. A competing
    /// request cannot consume a challenge after it has been rotated.
    pub async fn transition<T: Serialize>(
        &self,
        space: &str,
        key: &str,
        old: &T,
        next: Option<&T>,
    ) -> Result<bool> {
        let name = digest(key);
        let previous = serde_json::to_string(old)?;
        let expires: Option<i64> = if let Some(value) = next {
            sqlx::query_scalar(
                "UPDATE nuts_session SET payload=$1
                 WHERE namespace=$2 AND name=$3 AND payload=$4 AND expires_at>$5 RETURNING expires_at",
            )
            .bind(serde_json::to_string(value)?)
            .bind(space)
            .bind(name)
            .bind(previous)
            .bind(now())
            .fetch_optional(self.write_pool())
            .await?
        } else {
            sqlx::query_scalar(
                "DELETE FROM nuts_session
                 WHERE namespace=$1 AND name=$2 AND payload=$3 AND expires_at>$4 RETURNING expires_at",
            )
            .bind(space)
            .bind(name)
            .bind(previous)
            .bind(now())
            .fetch_optional(self.write_pool())
            .await?
        };
        Ok(expires.is_some_and(|t| t > now()))
    }
    /// Exchange a live, expected session for a new single-use handle in
    /// one statement. A lost race cannot leave an extra grant behind and
    /// an insertion failure leaves the old handle usable for a retry.
    pub async fn rotate<T: Serialize>(
        &self,
        old: (&str, &str, &T),
        new: (&str, &str, &T),
        expires: i64,
    ) -> Result<bool> {
        if old.1.is_empty()
            || new.1.is_empty()
            || expires <= now()
            || (old.0 == new.0 && nuts_core::secret_eq(old.1, new.1))
        {
            return Err(Error::invalid("invalid session rotation"));
        }
        // Rotation replaces expires_at, so RETURNING cannot check the old
        // deadline. Require both the node and the database clocks to permit
        // the grant at the time of the compare-and-set.
        const SQLITE: &str = "UPDATE nuts_session SET namespace=$1,name=$2,payload=$3,expires_at=$4
             WHERE namespace=$5 AND name=$6 AND payload=$7 AND expires_at>$8
               AND expires_at>unixepoch() AND $4>unixepoch()";
        const POSTGRES: &str = "UPDATE nuts_session SET namespace=$1,name=$2,payload=$3,expires_at=$4
             WHERE namespace=$5 AND name=$6 AND payload=$7 AND expires_at>$8
               AND expires_at>EXTRACT(EPOCH FROM clock_timestamp()) AND $4>EXTRACT(EPOCH FROM clock_timestamp())";
        let query = sqlx::query(if self.sqlite { SQLITE } else { POSTGRES })
            .bind(new.0)
            .bind(digest(new.1))
            .bind(serde_json::to_string(new.2)?)
            .bind(expires)
            .bind(old.0)
            .bind(digest(old.1))
            .bind(serde_json::to_string(old.2)?);
        let mut writer = self.write_pool().acquire().await?;
        let result = query
            .bind(now())
            .execute(&mut *writer)
            .instrument(self.sql_span("UPDATE"))
            .await?;
        Ok(result.rows_affected() == 1 && expires > now())
    }
    pub async fn prune(&self) -> Result<u64> {
        Ok(sqlx::query("DELETE FROM nuts_session WHERE expires_at<=$1")
            .bind(now())
            .execute(self.write_pool())
            .await?
            .rows_affected())
    }
}
// A pool queue, lock or network wait can extend past the deadline used by
// the SQL filter. Recheck at the caller before releasing any session data.
fn decode_live<T: DeserializeOwned>(row: Option<(String, i64)>) -> Result<Option<T>> {
    decode(
        row.filter(|(_, deadline)| *deadline > now())
            .map(|(value, _)| value),
    )
}
fn decode<T: DeserializeOwned>(row: Option<String>) -> Result<Option<T>> {
    row.map(|s| serde_json::from_str(&s).map_err(|_| Error::internal()))
        .transpose()
}

#[cfg(test)]
mod tests {
    use super::*;
    use nuts_core::random_token;
    async fn contract(db: Store) {
        let key = random_token();
        assert!(db.healthy().await);
        db.put("config", &key, &1).await.unwrap();
        db.put("config", &key, &2).await.unwrap();
        assert_eq!(db.get::<i32>("config", &key).await.unwrap(), Some(2));
        assert!(db.delete("config", &key).await.unwrap());
        let next = random_token();
        let other = random_token();
        assert!(db.claim("start", &key, "live", now() + 60).await.unwrap());
        assert!(db.claim("end", &other, "live", now() + 60).await.unwrap());
        let source = ("start", key.as_str(), &"live");
        let target = ("end", next.as_str(), &"new");
        assert!(
            db.rotate(source, ("end", &other, &"new"), now() + 60)
                .await
                .is_err()
        );
        assert!(
            !db.rotate(("start", &key, &"stale"), target, now() + 60)
                .await
                .unwrap()
        );
        assert!(db.rotate(source, target, now() + 60).await.unwrap());
        assert!(!db.rotate(source, target, now() + 60).await.unwrap());
        assert!(db.session::<String>("start", &key).await.unwrap().is_none());
        assert_eq!(
            db.take::<String>("end", &next).await.unwrap().as_deref(),
            Some("new")
        );
        assert_eq!(
            db.take::<String>("end", &other).await.unwrap().as_deref(),
            Some("live")
        );
        let mut contenders = tokio::task::JoinSet::new();
        for _ in 0..24 {
            let store = db.clone();
            let name = key.clone();
            contenders.spawn(async move {
                store
                    .claim("code", &name, "secret", now() + 60)
                    .await
                    .unwrap()
            });
        }
        let mut wins = 0;
        while let Some(result) = contenders.join_next().await {
            if result.unwrap() {
                wins += 1
            }
        }
        assert_eq!(wins, 1);
        assert_eq!(
            db.session::<String>("code", &key).await.unwrap().as_deref(),
            Some("secret")
        );
        assert!(db.take::<String>("code", &key).await.unwrap().is_some());
        assert!(db.take::<String>("code", &key).await.unwrap().is_none());
        assert!(db.claim("transition", &key, &1, now() + 60).await.unwrap());
        let mut changes = tokio::task::JoinSet::new();
        for _ in 0..16 {
            let store = db.clone();
            let id = key.clone();
            changes.spawn(async move {
                store
                    .transition("transition", &id, &1, Some(&2))
                    .await
                    .unwrap()
            });
        }
        let mut winners = 0;
        while let Some(won) = changes.join_next().await {
            winners += usize::from(won.unwrap());
        }
        assert_eq!(winners, 1);
        assert_eq!(db.take::<i32>("transition", &key).await.unwrap(), Some(2));
        assert!(db.claim("expired", &key, &1, now() + 60).await.unwrap());
        sqlx::query("UPDATE nuts_session SET expires_at=0 WHERE namespace='expired' AND name=$1")
            .bind(digest(&key))
            .execute(db.write_pool())
            .await
            .unwrap();
        assert!(db.session::<i32>("expired", &key).await.unwrap().is_none());
        assert!(!db.transition("expired", &key, &1, None).await.unwrap());
        assert!(db.take::<i32>("expired", &key).await.unwrap().is_none());
        assert!(db.prune().await.unwrap() >= 1);
        let mut tx = db.begin().await.unwrap();
        sqlx::query("INSERT INTO nuts_kv(namespace,name,payload) VALUES('rollback',$1,'1')")
            .bind(&key)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.rollback().await.unwrap();
        assert_eq!(db.get::<i64>("rollback", &key).await.unwrap(), None);
        db.migrate().await.unwrap();
    }
    #[tokio::test]
    async fn sqlite_modes_and_private_files() {
        let temp = tempfile::tempdir().unwrap();
        let data = temp.path().join("db #1? 50% completed");
        let dsn = sqlite::default_path(&data).await.unwrap();
        let db = Store::connect(&dsn, 2).await.unwrap();
        db.put("test", "key", "value").await.unwrap();
        let file = data.join("sqlite.db");
        assert!(file.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for item in [&data, &file] {
                assert_eq!(item.metadata().unwrap().permissions().mode() & 0o077, 0);
            }
        }
        db.close().await;
        let db = Store::connect(&dsn, 2).await.unwrap();
        assert_eq!(
            db.get::<String>("test", "key").await.unwrap().as_deref(),
            Some("value")
        );
        for suffix in [
            "mode=ro",
            "mode=rw",
            "mode=other",
            "mode=memory&mode=rwc",
            "immutable=1",
            "unknown=1",
        ] {
            let file = temp.path().join("missing");
            let url = format!("sqlite:file:{}?{suffix}", file.display());
            assert!(Store::connect(&url, 2).await.is_err(), "{suffix}");
            assert!(!file.exists());
        }
        for uri in [
            "sqlite::memory:",
            "sqlite:file::memory:?cache=shared",
            "sqlite:file:test?mode=memory&cache=shared",
        ] {
            let db = Store::connect(uri, 4).await.unwrap();
            assert!(db.healthy().await);
            assert_eq!(db.pool.options().get_max_connections(), 1);
        }
    }
    #[tokio::test]
    async fn sqlite_writer_is_serial_and_does_not_block_readers() {
        let temp = tempfile::tempdir().unwrap();
        let dsn = sqlite::default_path(temp.path()).await.unwrap();
        let db = Store::connect(&dsn, 3).await.unwrap();
        assert_eq!(db.pool().options().get_max_connections(), 2);
        assert_eq!(db.write_pool().options().get_max_connections(), 1);
        assert!(
            sqlx::query("DELETE FROM nuts_kv")
                .execute(db.pool())
                .await
                .is_err()
        );
        db.put("test", "value", &1).await.unwrap();
        let mut tx = db.begin().await.unwrap();
        sqlx::query("UPDATE nuts_kv SET payload='2'")
            .execute(&mut *tx)
            .await
            .unwrap();
        // An open WAL transaction cannot starve independent readers. They
        // continue to see the last committed version until the writer commits.
        assert_eq!(db.get::<i32>("test", "value").await.unwrap(), Some(1));
        assert!(db.write_pool().try_acquire().is_none());
        let readers = tokio::try_join!(db.pool().acquire(), db.pool().acquire()).unwrap();
        assert_eq!(db.connections(), (3, 0));
        drop(readers);
        tx.commit().await.unwrap();
        assert_eq!(db.get::<i32>("test", "value").await.unwrap(), Some(2));
        db.close().await;
        assert!(db.pool().is_closed() && db.write_pool().is_closed());

        let single = Store::connect(&dsn, 1).await.unwrap();
        assert!(single.writer.is_none());
        contract(single).await;
    }
    #[tokio::test]
    async fn sqlite() {
        contract(Store::memory().await.unwrap()).await;
        let temp = tempfile::tempdir().unwrap();
        let dsn = format!(
            "sqlite:file:{}/node?_pragma=foreign_keys(1)&journal_mode(WAL)",
            temp.path().display()
        );
        let db = Store::connect(&dsn, 4).await.unwrap();
        contract(db.clone()).await;
        db.close().await;
        let db = Store::connect(&dsn, 4).await.unwrap();
        assert!(db.healthy().await);
    }
    #[tokio::test]
    #[ignore = "requires an empty, disposable NUTS_TEST_DATABASE PostgreSQL database"]
    async fn postgres() {
        contract(
            Store::connect(&std::env::var("NUTS_TEST_DATABASE").unwrap(), 4)
                .await
                .unwrap(),
        )
        .await
    }
}
