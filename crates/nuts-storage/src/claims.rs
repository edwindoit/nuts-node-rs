//! SQLite WAL has one writer. Share a durable commit among claims already
//! queued at that writer. Do not wait to fill a batch or relax synchronous I/O.
use super::Store;
use nuts_core::{Error, Result, digest, now};
use serde::Serialize;
use sqlx::{AnyConnection, AnyPool};
use tokio::sync::{mpsc, oneshot};
use tracing::Instrument;

struct Claim {
    space: String,
    name: String,
    payload: String,
    expires: i64,
}

impl Claim {
    async fn insert(&self, writer: &mut AnyConnection) -> Result<bool> {
        // Sample after checkout and, for a batch, after taking the write lock.
        let current = now();
        if self.expires <= current {
            return Ok(false);
        }
        let result = sqlx::query(
            "INSERT INTO nuts_session(namespace,name,payload,expires_at) VALUES($1,$2,$3,$4)
             ON CONFLICT(namespace,name) DO UPDATE SET payload=excluded.payload,expires_at=excluded.expires_at
             WHERE nuts_session.expires_at<=$5",
        )
        .bind(&self.space)
        .bind(&self.name)
        .bind(&self.payload)
        .bind(self.expires)
        .bind(current)
        .execute(writer)
        .await?;
        Ok(result.rows_affected() == 1)
    }
}

struct Pending {
    claim: Claim,
    won: bool,
    reply: oneshot::Sender<Result<bool>>,
}

async fn commit(pool: &AnyPool, batch: &mut [Pending]) -> Result<()> {
    if let [one] = batch {
        let mut writer = pool.acquire().await?;
        one.won = one.claim.insert(&mut writer).await?;
    } else {
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
        for entry in batch {
            entry.won = entry.claim.insert(&mut tx).await?;
        }
        tx.commit().await?;
    }
    Ok(())
}

#[derive(Clone)]
pub(super) struct ClaimQueue(mpsc::Sender<Pending>);

impl ClaimQueue {
    pub(super) fn start(pool: &AnyPool) -> Self {
        let (sender, mut receiver) = mpsc::channel::<Pending>(64);
        let pool = pool.clone();
        tokio::spawn(async move {
            let mut batch = Vec::with_capacity(16);
            while receiver.recv_many(&mut batch, 16).await > 0 {
                batch.retain(|entry| !entry.reply.is_closed());
                if batch.is_empty() {
                    continue;
                }
                let result = commit(&pool, &mut batch).await;
                // Even a successful INSERT must not produce a grant before
                // COMMIT. A failed transaction fails the entire batch closed.
                for entry in batch.drain(..) {
                    let _ = entry.reply.send(result.clone().map(|()| entry.won));
                }
            }
        });
        Self(sender)
    }

    async fn submit(&self, claim: Claim) -> Result<bool> {
        let (reply, result) = oneshot::channel();
        self.0
            .send(Pending {
                claim,
                won: false,
                reply,
            })
            .await
            .map_err(|_| Error::internal())?;
        result.await.map_err(|_| Error::internal())?
    }
}

impl Store {
    /// Insert only when the old record is absent or expired. The SQL
    /// constraint arbitrates across processes and within the same batch.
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
        let claim = Claim {
            space: space.to_owned(),
            name: digest(key),
            payload: serde_json::to_string(value)?,
            expires,
        };
        let won = async {
            if let Some(queue) = &self.claims {
                queue.submit(claim).await
            } else {
                let mut writer = self.write_pool().acquire().await?;
                claim.insert(&mut writer).await
            }
        }
        .instrument(self.sql_span("INSERT"))
        .await?;
        if expires <= now() {
            return Err(Error::invalid("expired session"));
        }
        Ok(won)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlite;

    #[tokio::test]
    async fn rollback_does_not_acknowledge_earlier_writes() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let url = sqlite::default_path(dir.path()).await?;
        let db = Store::connect(&url, 2).await?;
        sqlx::query(
            "CREATE TRIGGER reject_claim BEFORE INSERT ON nuts_session
                     WHEN NEW.namespace='reject' BEGIN SELECT RAISE(ABORT, 'rejected'); END",
        )
        .execute(db.write_pool())
        .await?;
        // Both sends occur in the same poll on this single-thread runtime.
        let (first, second) = tokio::join!(
            db.claim("accept", "a", &1, now() + 60),
            db.claim("reject", "b", &2, now() + 60)
        );
        assert!(first.is_err() && second.is_err());
        assert_eq!(db.session::<i32>("accept", "a").await?, None);
        assert!(db.claim("accept", "a", &3, now() + 60).await?);
        db.close().await;
        let reopened = Store::connect(&url, 2).await?;
        assert_eq!(reopened.session::<i32>("accept", "a").await?, Some(3));
        assert_eq!(reopened.session::<i32>("reject", "b").await?, None);
        Ok(())
    }

    #[tokio::test]
    async fn queued_expiry_and_duplicates_are_independent() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let url = sqlite::default_path(dir.path()).await?;
        let db = Store::connect(&url, 2).await?;
        let other = Store::connect(&url, 2).await?;
        let held = db.write_pool().acquire().await?;
        let deadline = now() + 2;
        let (expired, first, second, other_node, ()) = tokio::join!(
            db.claim("test", "short", &0, deadline),
            db.claim("test", "shared", &1, deadline + 60),
            db.claim("test", "shared", &2, deadline + 60),
            other.claim("test", "shared", &3, deadline + 60),
            async {
                while now() < deadline {
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                }
                drop(held);
            }
        );
        assert!(expired.is_err());
        assert_eq!(db.session::<i32>("test", "short").await?, None);
        assert!(!first? && !second? && other_node?);
        assert_eq!(db.session::<i32>("test", "shared").await?, Some(3));
        Ok(())
    }
}
