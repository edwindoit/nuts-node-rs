use crate::{Algorithm, PrivateKey, PublicKey};
use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use async_trait::async_trait;
use moka::future::Cache;
use nuts_core::{Config, Error, Result, b64, random_token, unb64};
use nuts_storage::{Store, Tx};
use rand::{RngCore, rngs::OsRng};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::fs;
use zeroize::Zeroizing;

#[async_trait]
pub trait KeyBackend: Send + Sync {
    async fn save(&self, name: &str, key: &PrivateKey) -> Result<()>;
    async fn load(&self, name: &str) -> Result<PrivateKey>;
    async fn remove(&self, name: &str) -> Result<()>;
    async fn healthy(&self) -> bool;
}

pub struct Filesystem(PathBuf);
impl Filesystem {
    pub async fn new(path: PathBuf) -> Result<Self> {
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        builder.mode(0o700);
        builder.recursive(true).create(&path).await?;
        if !fs::symlink_metadata(&path).await?.is_dir() {
            return Err(Error::invalid("invalid key directory"));
        }
        Ok(Self(path))
    }
    fn path(&self, name: &str) -> Result<PathBuf> {
        if name.is_empty()
            || name.len() > 180
            || !name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
        {
            return Err(Error::invalid("invalid key name"));
        }
        Ok(self.0.join(format!("{name}_private.pem")))
    }
}

/// Create in the destination directory and publish with a no-replace link.
/// Another node cannot observe a partial PEM or wrapping key.
async fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::{fs, io::Write};
    let path = path.to_owned();
    let bytes = Zeroizing::new(bytes.to_vec());
    // std::fs on the blocking pool avoids an extra, non-wiping I/O buffer.
    tokio::task::spawn_blocking(move || {
        let temp = path.with_file_name(format!(".{}.tmp", random_token()));
        let mut opts = fs::OpenOptions::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.create_new(true).write(true).open(&temp)?;
        let result = (|| {
            file.write_all(&bytes)?;
            file.sync_all()?;
            fs::hard_link(&temp, &path)
        })();
        drop(file);
        fs::remove_file(temp)?;
        match result {
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                Err(Error::conflict("key already exists"))
            }
            other => Ok(other?),
        }
    })
    .await
    .map_err(|_| Error::internal())?
}

async fn read_secret(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    use std::{fs, io::Read};
    let path = path.to_owned();
    tokio::task::spawn_blocking(move || {
        let mut opts = fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        #[cfg(not(unix))]
        if !fs::symlink_metadata(&path)?.is_file() {
            return Err(Error::invalid("invalid key file"));
        }
        let mut file = opts.open(&path)?;
        // Validate the opened object. A rename cannot swap it after this check.
        let meta = file.metadata()?;
        if !meta.is_file() || meta.len() == 0 || meta.len() > 64 * 1024 {
            return Err(Error::invalid("invalid key file"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o077 != 0 {
                return Err(Error::invalid(
                    "private key file permissions must be 0600 or stricter",
                ));
            }
        }
        let mut data = Zeroizing::new(vec![0u8; meta.len() as usize]);
        file.read_exact(&mut data)?;
        if file.read(&mut [0])? != 0 {
            return Err(Error::invalid("key file changed while reading"));
        }
        Ok(data)
    })
    .await
    .map_err(|_| Error::internal())?
}
#[async_trait]
impl KeyBackend for Filesystem {
    async fn save(&self, name: &str, key: &PrivateKey) -> Result<()> {
        write_new(&self.path(name)?, key.pem()?.as_bytes()).await
    }
    async fn load(&self, name: &str) -> Result<PrivateKey> {
        let data = read_secret(&self.path(name)?).await?;
        PrivateKey::from_pem(
            std::str::from_utf8(&data).map_err(|_| Error::invalid("bad key file"))?,
        )
    }
    async fn remove(&self, name: &str) -> Result<()> {
        Ok(fs::remove_file(self.path(name)?).await?)
    }
    async fn healthy(&self) -> bool {
        fs::symlink_metadata(&self.0)
            .await
            .is_ok_and(|m| m.is_dir() && !m.permissions().readonly())
    }
}

pub struct SqlBackend {
    db: Store,
    wrapping_key: Zeroizing<[u8; 32]>,
}
impl SqlBackend {
    pub async fn new(db: Store, dir: PathBuf) -> Result<Self> {
        let fs = Filesystem::new(dir).await?;
        let path = fs.0.join("sql.wrapping-key");
        if !tokio::fs::try_exists(&path).await? {
            if sqlx::query("SELECT 1 FROM nuts_key LIMIT 1")
                .fetch_optional(db.pool())
                .await?
                .is_some()
            {
                return Err(Error::invalid("missing SQL wrapping key"));
            }
            let mut k = Zeroizing::new([0u8; 32]);
            OsRng.fill_bytes(k.as_mut());
            if let Err(e) = write_new(&path, k.as_ref()).await
                && e.status.as_u16() != 409
            {
                return Err(e);
            }
        }
        let bytes = read_secret(&path).await?;
        let wrapping_key = Zeroizing::new(
            bytes
                .as_slice()
                .try_into()
                .map_err(|_| Error::invalid("invalid wrapping key"))?,
        );
        Ok(Self { db, wrapping_key })
    }
}

/// Seal confidential bytes under a 256-bit random key. The context must
/// identify the protocol and object that is allowed to open this record.
pub fn seal(data: &[u8], secret: &[u8; 32], context: &str) -> Result<String> {
    let mut iv = [0; 12];
    OsRng.fill_bytes(&mut iv);
    let mut sealed = Vec::with_capacity(data.len() + 28);
    sealed.extend_from_slice(&iv);
    let ciphertext = Aes256Gcm::new(secret.into())
        .encrypt(
            &Nonce::from(iv),
            Payload {
                msg: data,
                aad: context.as_bytes(),
            },
        )
        .map_err(|_| Error::internal())?;
    sealed.extend_from_slice(&ciphertext);
    Ok(b64(sealed))
}

/// Authenticate ciphertext and context before exposing any plaintext.
pub fn open_sealed(encoded: &str, secret: &[u8; 32], context: &str) -> Result<Zeroizing<Vec<u8>>> {
    let sealed = unb64(encoded)?;
    let (iv, ct) = sealed.split_at_checked(12).ok_or_else(Error::internal)?;
    let iv = <[u8; 12]>::try_from(iv).map_err(|_| Error::internal())?;
    let clear = Aes256Gcm::new(secret.into())
        .decrypt(
            &Nonce::from(iv),
            Payload {
                msg: ct,
                aad: context.as_bytes(),
            },
        )
        .map_err(|_| Error::internal())?;
    Ok(Zeroizing::new(clear))
}

impl PrivateKey {
    pub fn wrapped(&self, secret: &[u8; 32], context: &str) -> Result<String> {
        seal(self.pkcs8()?.as_bytes(), secret, context)
    }
    pub fn from_wrapped(encoded: &str, secret: &[u8; 32], context: &str) -> Result<Self> {
        Self::from_pkcs8(&open_sealed(encoded, secret, context)?)
    }
}
#[async_trait]
impl KeyBackend for SqlBackend {
    async fn save(&self, name: &str, key: &PrivateKey) -> Result<()> {
        let sealed = key.wrapped(&self.wrapping_key, name)?;
        sqlx::query("INSERT INTO nuts_key(name,ciphertext) VALUES($1,$2)")
            .bind(name)
            .bind(sealed)
            .execute(self.db.pool())
            .await?;
        Ok(())
    }
    async fn load(&self, name: &str) -> Result<PrivateKey> {
        let encoded: String = sqlx::query_scalar("SELECT ciphertext FROM nuts_key WHERE name=$1")
            .bind(name)
            .fetch_one(self.db.pool())
            .await?;
        PrivateKey::from_wrapped(&encoded, &self.wrapping_key, name)
    }
    async fn remove(&self, name: &str) -> Result<()> {
        sqlx::query("DELETE FROM nuts_key WHERE name=$1")
            .bind(name)
            .execute(self.db.pool())
            .await?;
        Ok(())
    }
    async fn healthy(&self) -> bool {
        self.db.healthy().await
    }
}
#[derive(Clone)]
pub struct KeyStore {
    db: Store,
    backend: Arc<dyn KeyBackend>,
    cache: Cache<String, Arc<PrivateKey>>,
}
impl KeyStore {
    pub fn new(db: Store, backend: Arc<dyn KeyBackend>) -> Self {
        Self {
            db,
            backend,
            cache: Cache::builder()
                .max_capacity(512)
                .time_to_live(Duration::from_secs(60))
                .build(),
        }
    }
    pub async fn open(cfg: &Config, db: Store) -> Result<Self> {
        let dir = cfg.datadir().join("crypto");
        let backend: Arc<dyn KeyBackend> = match cfg.get("crypto.storage") {
            "" | "fs" => Arc::new(Filesystem::new(dir).await?),
            "sql" => Arc::new(SqlBackend::new(db.clone(), dir).await?),
            _ => return Err(Error::invalid("unsupported crypto.storage")),
        };
        Ok(Self::new(db, backend))
    }
    pub async fn healthy(&self) -> bool {
        self.backend.healthy().await
    }
    pub async fn prepare(&self, alg: Algorithm) -> Result<(String, PublicKey)> {
        let private = PrivateKey::generate(alg).await?;
        let name = random_token();
        self.backend.save(&name, &private).await?;
        Ok((name, private.public()))
    }
    pub async fn link(tx: &mut Tx, kid: &str, name: &str) -> Result<()> {
        sqlx::query("INSERT INTO key_reference(kid,key_name,version) VALUES ($1,$2,'1')")
            .bind(kid)
            .bind(name)
            .execute(&mut **tx)
            .await?;
        Ok(())
    }
    pub async fn discard(&self, name: &str) -> Result<()> {
        self.cache.invalidate(name).await;
        self.backend.remove(name).await
    }
    pub async fn get(&self, kid: &str) -> Result<Arc<PrivateKey>> {
        // Resolve every reference from SQL so deleting a reference immediately
        // revokes access, including on other nodes sharing the database.
        let name: String = sqlx::query_scalar("SELECT key_name FROM key_reference WHERE kid=$1")
            .bind(kid)
            .fetch_optional(self.db.pool())
            .await?
            .ok_or_else(|| Error::invalid("private key not found"))?;
        if let Some(key) = self.cache.get(&name).await {
            return Ok(key);
        }
        let key = Arc::new(self.backend.load(&name).await?);
        self.cache.insert(name, key.clone()).await;
        Ok(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn key_persistence_and_revocation() {
        for sql in [false, true] {
            let temp = tempfile::tempdir().unwrap();
            let db = Store::memory().await.unwrap();
            let dir = temp.path().to_owned();
            let backend: Arc<dyn KeyBackend> = if sql {
                Arc::new(SqlBackend::new(db.clone(), dir).await.unwrap())
            } else {
                Arc::new(Filesystem::new(dir).await.unwrap())
            };
            let ks = KeyStore::new(db.clone(), backend);
            let (name, public) = ks.prepare(Algorithm::P256).await.unwrap();
            let mut tx = db.begin().await.unwrap();
            KeyStore::link(&mut tx, "kid", &name).await.unwrap();
            tx.commit().await.unwrap();
            let key = ks.get("kid").await.unwrap();
            assert_eq!(key.public().thumbprint(), public.thumbprint());
            assert!(ks.backend.save(&name, &key).await.is_err());
            if sql {
                sqlx::query("UPDATE nuts_key SET name='swapped'")
                    .execute(db.pool())
                    .await
                    .unwrap();
                assert!(ks.backend.load("swapped").await.is_err());
            } else {
                assert!(ks.backend.load("../../outside").await.is_err());
                ks.discard(&name).await.unwrap();
            }
            sqlx::query("DELETE FROM key_reference")
                .execute(db.pool())
                .await
                .unwrap();
            assert!(ks.get("kid").await.is_err());
        }
    }
}
