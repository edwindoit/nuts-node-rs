//! Byte-bounded cache for validated, public HTTP resources. A URL may carry
//! different protocols, so entries include the concrete validated type.
//! Never cache authorization grants, proof requests or personalized data.
use crate::{Error, Outbound, Reply, Result, sha256};
use moka::{future::Cache, policy::Expiry};
use reqwest::{
    StatusCode,
    header::{self, HeaderMap, HeaderName},
};
use std::{
    any::{Any, TypeId},
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};

type Key = (TypeId, [u8; 32]);
#[derive(Clone)]
struct Entry {
    decoded: Arc<dyn Any + Send + Sync>,
    ttl: Duration,
    weight: u32,
}

struct Lifetime;
impl Expiry<Key, Entry> for Lifetime {
    fn expire_after_create(&self, _: &Key, value: &Entry, _: Instant) -> Option<Duration> {
        Some(value.ttl)
    }
}

#[derive(Clone)]
pub(crate) struct PublicCache {
    entries: Cache<Key, Entry>,
    budget: u64,
}
impl PublicCache {
    pub fn new(budget: u64) -> Self {
        Self {
            entries: Cache::builder()
                .max_capacity(budget)
                .weigher(|_: &Key, v: &Entry| v.weight)
                .expire_after(Lifetime)
                .build(),
            budget,
        }
    }
}

pub struct Cacheable<T> {
    value: T,
    weight: u32,
    lifetime: Duration,
}
impl Reply {
    /// Call only after all resource-specific checks succeeded. Account for
    /// decoded data such as decompressed status lists and parsed JSON trees.
    pub fn public<T>(self, value: T, decoded_bytes: usize, maximum: Duration) -> Cacheable<T> {
        let lifetime = if self.status == StatusCode::OK && self.anonymous_get {
            freshness(&self.headers, SystemTime::now())
                .unwrap_or_default()
                .min(maximum)
                .min(Duration::from_secs(300))
        } else {
            Duration::ZERO
        };
        let weight = self
            .body
            .len()
            .max(decoded_bytes)
            .saturating_add(256)
            .try_into()
            .unwrap_or(u32::MAX);
        Cacheable {
            value,
            weight,
            lifetime,
        }
    }
}
impl Outbound {
    /// Share a concurrent miss, including the validation work. Failed
    /// verification never populates the cache. Key material is not logged.
    pub async fn public_resource<T: Any + Send + Sync>(
        &self,
        id: &str,
        load: impl Future<Output = Result<Cacheable<T>>>,
    ) -> Result<Arc<T>> {
        let cache = &self.cache;
        if cache.budget == 0 {
            return Ok(Arc::new(load.await?.value));
        }
        let key = (TypeId::of::<T>(), sha256(id));
        let entry = cache
            .entries
            .try_get_with(key, async {
                let item = load.await?;
                let ttl = if u64::from(item.weight) > cache.budget {
                    Duration::ZERO
                } else {
                    item.lifetime
                };
                Ok::<_, Error>(Entry {
                    decoded: Arc::new(item.value),
                    ttl,
                    weight: item.weight,
                })
            })
            .await
            .map_err(|e| (*e).clone())?;
        entry.decoded.downcast::<T>().map_err(|_| Error::internal())
    }
    pub async fn invalidate_public<T: Any>(&self, id: &str) {
        self.cache
            .entries
            .invalidate(&(TypeId::of::<T>(), sha256(id)))
            .await;
    }
}

fn seconds(value: &str) -> Option<Duration> {
    let s = value
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(value);
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(Duration::from_secs(s.parse().ok()?))
}
fn single(headers: &HeaderMap, key: HeaderName) -> Option<Option<&str>> {
    let values = headers.get_all(key);
    let mut fields = values.iter();
    let first = fields.next();
    if fields.next().is_some() {
        return None;
    }
    first.map(|v| v.to_str()).transpose().ok()
}
/// Conservative shared-cache semantics. No heuristic freshness, revalidation,
/// variants, cookies, or serving stale metadata on network errors.
fn freshness(headers: &HeaderMap, now: SystemTime) -> Option<Duration> {
    if headers.contains_key(header::SET_COOKIE)
        || headers.contains_key(header::VARY)
        || headers.contains_key(header::PRAGMA)
    {
        return None;
    }
    let mut shared = None;
    let mut ordinary = None;
    for line in headers.get_all(header::CACHE_CONTROL) {
        for directive in line.to_str().ok()?.split(',').map(str::trim) {
            let (name, value) = directive
                .split_once('=')
                .map_or((directive, ""), |(n, v)| (n.trim(), v.trim()));
            if ["private", "no-cache", "no-store"]
                .iter()
                .any(|d| d.eq_ignore_ascii_case(name))
            {
                return None;
            }
            if name.eq_ignore_ascii_case("s-maxage") {
                if shared.replace(seconds(value)?).is_some() {
                    return None;
                }
            } else if name.eq_ignore_ascii_case("max-age")
                && ordinary.replace(seconds(value)?).is_some()
            {
                return None;
            }
        }
    }
    let date = single(headers, header::DATE)?
        .map(httpdate::parse_http_date)
        .transpose()
        .ok()?
        .unwrap_or(now);
    let apparent = now.duration_since(date).unwrap_or_default();
    let age = match single(headers, header::AGE)? {
        Some(value) => seconds(value)?,
        None => Duration::ZERO,
    };
    let bound = if let Some(max) = shared.or(ordinary) {
        max
    } else {
        let expiry = httpdate::parse_http_date(single(headers, header::EXPIRES)??).ok()?;
        expiry.duration_since(date).ok()?
    };
    Some(bound.saturating_sub(age.max(apparent)))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn ttl(lines: &[(&'static str, &str)]) -> u64 {
        let mut headers = HeaderMap::new();
        for &(name, v) in lines {
            headers.append(name, v.parse().unwrap());
        }
        let now = httpdate::parse_http_date("Tue, 19 Dec 2023 00:01:00 GMT").unwrap();
        freshness(&headers, now).unwrap_or_default().as_secs()
    }
    #[test]
    fn honors_all_shared_cache_directives() {
        let default = ("cache-control", "public, max-age=120");
        assert_eq!(ttl(&[default]), 120);
        assert_eq!(ttl(&[default, ("age", "75")]), 45);
        assert_eq!(ttl(&[default, ("cache-control", "S-MaxAge = \"15\"")]), 15);
        assert_eq!(
            ttl(&[default, ("date", "Tue, 19 Dec 2023 00:00:00 GMT")]),
            60
        );
        assert_eq!(ttl(&[("expires", "Tue, 19 Dec 2023 00:03:00 GMT")]), 120);
        for extra in [
            ("cache-control", "No-StOrE"),
            ("cache-control", "PRIVATE"),
            ("cache-control", "no-cache=\"token\""),
            ("cache-control", "max-age=120"),
            ("age", "-2"),
            ("age", "500"),
            ("vary", "*"),
            ("set-cookie", "sid=session"),
        ] {
            assert_eq!(ttl(&[default, extra]), 0)
        }
        assert_eq!(ttl(&[]), 0)
    }
}
