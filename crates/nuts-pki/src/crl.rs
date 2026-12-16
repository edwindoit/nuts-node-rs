//! Direct, complete RFC 5280 certificate revocation lists. Only authenticated
//! responses can replace a snapshot. A failed refresh never clears a revocation.
use super::{Pki, bad, parse};
use arc_swap::ArcSwapOption;
use moka::sync::Cache;
use nuts_core::{Error, Outbound, Result, digest, now};
use std::{
    sync::{
        Arc,
        atomic::{AtomicI64, Ordering},
    },
    time::Duration,
};
use tokio::sync::{Mutex, Notify, Semaphore};
use x509_parser::{
    extensions::{DistributionPointName, GeneralName, ParsedExtension},
    oid_registry::{OID_X509_EXT_CRL_DISTRIBUTION_POINTS, OID_X509_EXT_DELTA_CRL_INDICATOR},
    prelude::{CertificateRevocationList, FromDer, X509Certificate},
};

const HOURLY: i64 = 3600;
const RETRY: i64 = 60;
const MAX_DISTRIBUTION_POINTS: usize = 8;
const SERIAL_BYTES: usize = 20;
type Serial = [u8; SERIAL_BYTES];

fn serial(mut raw: &[u8]) -> Result<Serial> {
    if raw.first() == Some(&0) {
        raw = &raw[1..]
    }
    if raw.len() > SERIAL_BYTES {
        return Err(bad());
    }
    let mut out = [0; SERIAL_BYTES];
    out[SERIAL_BYTES - raw.len()..].copy_from_slice(raw);
    Ok(out)
}

struct List {
    number: Option<Serial>,
    digest: String,
    issued: i64,
    expires: i64,
    loaded: i64,
    serials: Vec<Serial>,
}
impl List {
    fn parse(der: &[u8], issuer: &[u8]) -> Result<Self> {
        let (remaining, crl) = CertificateRevocationList::from_der(der).map_err(|_| bad())?;
        let ca = parse(issuer)?;
        let issued = crl.last_update().timestamp();
        let expires = crl.next_update().ok_or_else(bad)?.timestamp();
        let now = now();
        if !remaining.is_empty()
            || !ca.is_ca()
            || ca
                .key_usage()
                .map_err(|_| bad())?
                .is_some_and(|ku| !ku.value.crl_sign())
            || ca.subject() != crl.issuer()
            || crl.signature_algorithm != crl.tbs_cert_list.signature
            || issued > now + 5
            || expires <= issued
            || crl.tbs_cert_list.extensions_map().is_err()
            || crl
                .extensions()
                .iter()
                .any(|e| e.critical || e.oid == OID_X509_EXT_DELTA_CRL_INDICATOR)
            || crl.tbs_cert_list.revoked_certificates.len() > 65536
        {
            return Err(bad());
        }
        crl.verify_signature(ca.public_key()).map_err(|_| bad())?;
        let mut serials = Vec::with_capacity(crl.tbs_cert_list.revoked_certificates.len());
        for entry in crl.iter_revoked_certificates() {
            if entry.extensions().iter().any(|e| e.critical) {
                return Err(bad());
            }
            serials.push(serial(entry.raw_serial())?);
        }
        serials.sort_unstable();
        serials.dedup();
        let number = crl
            .crl_number()
            .map(|n| serial(&n.to_bytes_be()))
            .transpose()?;
        Ok(Self {
            number,
            digest: digest(der),
            issued,
            expires,
            loaded: now,
            serials,
        })
    }
    fn replaces(&self, old: &Self) -> bool {
        if self.issued < old.issued || self.number < old.number {
            return false;
        }
        if old.number.is_some() && self.number == old.number {
            return self.digest == old.digest;
        }
        self.issued > old.issued || self.number > old.number || self.digest == old.digest
    }
}
struct Source {
    endpoint: String,
    issuer: Vec<u8>,
    list: ArcSwapOption<List>,
    due: AtomicI64,
    loading: Mutex<()>,
}
impl Source {
    fn pending(&self) -> bool {
        self.due.load(Ordering::Acquire) <= now()
    }
    fn check(&self, id: &Serial, softfail: bool) -> Result<()> {
        if let Some(list) = self.list.load().as_ref() {
            if list.serials.binary_search(id).is_ok() {
                return Err(Error::forbidden("certificate has been revoked"));
            }
            if list.expires > now() {
                return Ok(());
            }
        }
        if softfail {
            Ok(())
        } else {
            Err(Error::forbidden(
                "certificate revocation status unavailable",
            ))
        }
    }
    async fn download(&self, http: &Outbound) -> Result<List> {
        let reply = tokio::time::timeout(Duration::from_secs(10), http.get(&self.endpoint))
            .await
            .map_err(|_| Error::upstream("CRL timeout"))??
            .success()?;
        let issuer = self.issuer.clone();
        let next = tokio::task::spawn_blocking(move || List::parse(&reply.body, &issuer))
            .await
            .map_err(|_| Error::internal())??;
        if self
            .list
            .load()
            .as_ref()
            .is_some_and(|old| !next.replaces(old))
        {
            return Err(Error::forbidden("refusing obsolete CRL"));
        }
        Ok(next)
    }
}

/// Cache capacity, list size, parsed serial count and concurrent downloads
/// are all bounded. Include the issuer in the key to isolate unrelated CAs.
pub(super) struct Registry {
    sources: Cache<String, Arc<Source>>,
    permits: Semaphore,
    requested: Notify,
}
impl Default for Registry {
    fn default() -> Self {
        Self {
            sources: Cache::builder()
                .max_capacity(64)
                .time_to_idle(Duration::from_secs(86400))
                .build(),
            permits: Semaphore::new(4),
            requested: Notify::new(),
        }
    }
}
impl Registry {
    fn sources(&self, cert: &X509Certificate<'_>, issuer: &[u8]) -> Result<Vec<Arc<Source>>> {
        let mut result = Vec::new();
        let Some(ext) = cert
            .get_extension_unique(&OID_X509_EXT_CRL_DISTRIBUTION_POINTS)
            .map_err(|_| bad())?
        else {
            return Ok(result);
        };
        let ParsedExtension::CRLDistributionPoints(points) = ext.parsed_extension() else {
            return Err(bad());
        };
        let ca = parse(issuer)?;
        if ca.subject() != cert.issuer() || !ca.is_ca() {
            return Err(bad());
        }
        let hash = digest(issuer);
        for point in &points.points {
            if point.crl_issuer.is_some() || point.reasons.is_some() {
                return Err(bad());
            }
            let Some(DistributionPointName::FullName(names)) = &point.distribution_point else {
                return Err(bad());
            };
            for name in names {
                let GeneralName::URI(uri) = name else {
                    continue;
                };
                if uri.is_empty() || uri.len() > 2048 || result.len() >= MAX_DISTRIBUTION_POINTS {
                    return Err(bad());
                }
                let key = format!("{hash}:{uri}");
                let source = self.sources.get_with(key, || {
                    Arc::new(Source {
                        endpoint: (*uri).to_owned(),
                        issuer: issuer.to_vec(),
                        list: ArcSwapOption::empty(),
                        due: AtomicI64::new(0),
                        loading: Mutex::new(()),
                    })
                });
                result.push(source);
            }
        }
        if result.is_empty() {
            return Err(bad());
        }
        Ok(result)
    }
    async fn refresh(&self, source: &Source, http: &Outbound) {
        if !source.pending() {
            return;
        }
        let _lock = source.loading.lock().await;
        if !source.pending() {
            return;
        }
        let Ok(_permit) = self.permits.acquire().await else {
            return;
        };
        let next = match source.download(http).await {
            Ok(list) => {
                let next = (list.expires - 60).clamp(now() + RETRY, now() + HOURLY);
                source.list.store(Some(Arc::new(list)));
                next
            }
            Err(_) => {
                tracing::warn!("CRL update failed, retaining previously authenticated list");
                now() + RETRY
            }
        };
        source.due.store(next, Ordering::Release);
    }
    pub(super) async fn maintain(&self, http: &Outbound) {
        loop {
            for (_, source) in self.sources.iter() {
                self.refresh(&source, http).await;
            }
            tokio::select! {
                _=tokio::time::sleep(Duration::from_secs(30))=>{},
                _=self.requested.notified()=>{},
            }
        }
    }
}

impl Pki {
    pub fn crls_stale(&self) -> bool {
        let t = now();
        self.0.crls.sources.iter().any(|(_, s)| {
            s.list
                .load()
                .as_ref()
                .is_none_or(|v| v.loaded < t - self.0.max_age || v.expires <= t)
        })
    }
    pub(super) async fn check_crls(&self, chain: &[Vec<u8>]) -> Result<()> {
        for pair in chain.windows(2).rev() {
            let cert = parse(&pair[0])?;
            let sources = self.0.crls.sources(&cert, &pair[1])?;
            let id = serial(cert.raw_serial())?;
            for source in sources {
                self.0.crls.refresh(&source, &self.0.http).await;
                source.check(&id, self.0.softfail)?;
            }
        }
        Ok(())
    }
    /// rustls's synchronous verifier cannot wait on the network. A first
    /// encounter schedules a fetch. Strict policy denies until it succeeds.
    pub(super) fn check_cached_crls(
        &self,
        cert: &X509Certificate<'_>,
        issuer: &[u8],
    ) -> Result<()> {
        let id = serial(cert.raw_serial())?;
        for source in self.0.crls.sources(cert, issuer)? {
            if source.pending() {
                self.0.crls.requested.notify_one()
            }
            source.check(&id, self.0.softfail)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
