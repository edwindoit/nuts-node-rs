use crate::{BODY_LIMIT, Config, Error, Result};
use bytes::{Bytes, BytesMut};
use ipnet::IpNet;
use opentelemetry::{global, propagation::Injector};
use reqwest::{
    Client, Method, RequestBuilder, StatusCode,
    dns::{Addrs, Name, Resolve, Resolving},
    header::HeaderMap,
    redirect::Policy,
};
use std::{io, net::IpAddr, sync::Arc, time::Duration};
use tracing::Instrument;
use tracing_opentelemetry::OpenTelemetrySpanExt;
use url::{Host, Url};

/// Same reserved prefixes as http/client/ssrf.go. Link-local metadata addresses
/// remain blocked even if an operator grants a broad private network exception.
const PRIVATE: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.31.196.0/24",
    "192.52.193.0/24",
    "192.88.99.0/24",
    "192.168.0.0/16",
    "192.175.48.0/24",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "2001::/23",
    "2001:db8::/32",
    "2002::/16",
    "2620:4f:8000::/48",
    "3fff::/20",
];
const METADATA: &[&str] = &[
    "168.63.129.16/32",
    "169.254.0.0/16",
    "fd00:ec2::254/128",
    "100.100.100.200/32",
    "fe80::/10",
];
struct Guard {
    strict: bool,
    denied: Vec<IpNet>,
    allowed: Vec<IpNet>,
    private: Vec<IpNet>,
}
fn nets<'a>(list: impl Iterator<Item = &'a str>) -> Result<Vec<IpNet>> {
    list.map(|s| s.parse().map_err(|_| Error::invalid("invalid CIDR")))
        .collect()
}
impl Guard {
    fn new(config: &Config) -> Result<Self> {
        Ok(Self {
            strict: config.strict(),
            denied: nets(
                config
                    .list("http.client.deniedcidrs")
                    .chain(METADATA.iter().copied()),
            )?,
            allowed: nets(config.list("http.client.allowedinternalcidrs"))?,
            private: nets(PRIVATE.iter().copied())?,
        })
    }
    fn check(&self, addr: IpAddr) -> bool {
        let ip = addr.to_canonical();
        if self.denied.iter().any(|net| net.contains(&ip))
            || ip.is_unspecified()
            || ip.is_multicast()
        {
            return false;
        }
        let local = self.private.iter().any(|n| n.contains(&ip))
            || matches!(ip,IpAddr::V6(v) if v.segments()[0]>>13!=1);
        !local || self.allowed.iter().any(|n| n.contains(&ip)) || (!self.strict && ip.is_loopback())
    }
    fn url(&self, url: &Url) -> Result<()> {
        if !(url.scheme() == "https" || (!self.strict && url.scheme() == "http"))
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
        {
            return Err(Error::invalid("forbidden outbound URL"));
        }
        let allowed = match url.host() {
            Some(Host::Ipv4(ip)) => self.check(ip.into()),
            Some(Host::Ipv6(ip)) => self.check(ip.into()),
            Some(Host::Domain(name)) => {
                !name.is_empty()
                    && (!self.strict
                        || name.trim_end_matches('.') != "localhost"
                        || !self.allowed.is_empty())
            }
            None => false,
        };
        if !allowed {
            return Err(Error::invalid("forbidden outbound address"));
        }
        Ok(())
    }
}
/// Check the actual addresses consumed by the connector. Never validate a
/// hostname and then resolve it a second time for the connection.
#[derive(Clone)]
struct SafeDns(Arc<Guard>);
impl Resolve for SafeDns {
    fn resolve(&self, name: Name) -> Resolving {
        let policy = self.0.clone();
        Box::pin(async move {
            let answers = tokio::net::lookup_host((name.as_str(), 0))
                .await?
                .take(64)
                .collect::<Vec<_>>();
            if answers.is_empty() || answers.iter().any(|a| !policy.check(a.ip())) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "prohibited DNS answer",
                )
                .into());
            }
            Ok(Box::new(answers.into_iter()) as Addrs)
        })
    }
}

struct TraceHeaders<'a>(&'a mut HeaderMap);
impl Injector for TraceHeaders<'_> {
    fn set(&mut self, name: &str, value: String) {
        // Only propagate trace context. Never forward cookies or baggage.
        if name == "traceparent"
            && let Ok(v) = value.parse()
        {
            self.0.insert("traceparent", v);
        }
    }
}

#[derive(Clone)]
pub struct Outbound {
    inner: Client,
    policy: Arc<Guard>,
    timeout: Duration,
    pub(crate) cache: crate::cache::PublicCache,
}
pub struct Reply {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
    pub(crate) anonymous_get: bool,
}
impl Reply {
    pub fn success(self) -> Result<Self> {
        if self.status.is_success() {
            Ok(self)
        } else if self.status == StatusCode::NOT_FOUND {
            Err(Error::missing("resource not found"))
        } else {
            Err(Error::upstream(format!(
                "remote server returned {}",
                self.status.as_u16()
            )))
        }
    }
    pub fn json<T: serde::de::DeserializeOwned>(&self) -> Result<T> {
        serde_json::from_slice(&self.body)
            .map_err(|_| Error::upstream("invalid remote JSON response"))
    }
}
impl Outbound {
    pub async fn new(config: &Config) -> Result<Self> {
        Self::with_tls(config, None).await
    }
    pub async fn with_tls(config: &Config, tls: Option<rustls::ClientConfig>) -> Result<Self> {
        let policy = Arc::new(Guard::new(config)?);
        let timeout = config.duration("httpclient.timeout")?;
        let mut builder = Client::builder()
            .use_rustls_tls()
            .no_proxy()
            .redirect(Policy::none())
            .dns_resolver(Arc::new(SafeDns(policy.clone())))
            .connect_timeout(Duration::from_secs(5))
            .timeout(timeout)
            .pool_idle_timeout(Duration::from_secs(60))
            .pool_max_idle_per_host(8)
            .user_agent(concat!("nuts-node-rs/", env!("CARGO_PKG_VERSION")));
        if let Some(custom) = tls {
            builder = builder.use_preconfigured_tls(custom);
        } else {
            let trust = config.get("tls.truststorefile");
            if !trust.is_empty()
                && (trust != "./config/ssl/truststore.pem" || tokio::fs::try_exists(trust).await?)
            {
                let pem = tokio::fs::read(trust).await?;
                for cert in reqwest::Certificate::from_pem_bundle(&pem)
                    .map_err(|_| Error::invalid("invalid trust store"))?
                {
                    builder = builder.add_root_certificate(cert);
                }
            }
        }
        Ok(Self {
            inner: builder.build().map_err(|_| Error::internal())?,
            policy,
            timeout,
            cache: crate::cache::PublicCache::new(config.integer("http.cache.maxbytes")),
        })
    }
    pub fn validate(&self, url: &str) -> Result<Url> {
        let url = Url::parse(url)?;
        self.policy.url(&url)?;
        Ok(url)
    }
    pub fn request(&self, method: Method, url: &str) -> Result<RequestBuilder> {
        Ok(self.inner.request(method, self.validate(url)?))
    }
    pub async fn get(&self, url: &str) -> Result<Reply> {
        self.send(self.request(Method::GET, url)?).await
    }
    pub async fn send(&self, request: RequestBuilder) -> Result<Reply> {
        self.send_bounded(request, BODY_LIMIT).await
    }
    /// Individual protocols may raise the default cap for large, bounded pages.
    pub async fn send_bounded(&self, request: RequestBuilder, limit: usize) -> Result<Reply> {
        let limit = limit.min(10 * 1024 * 1024);
        let mut req = request
            .build()
            .map_err(|_| Error::invalid("invalid HTTP request"))?;
        self.policy.url(req.url())?;
        // A protocol-specific deadline may tighten the configured bound.
        let timeout = req.timeout().copied().unwrap_or(self.timeout);
        *req.timeout_mut() = Some(timeout.min(self.timeout));
        let span = tracing::info_span!(target:"nuts_core::request", "http-client",
            otel.kind="client", http.request.method=%req.method(),
            http.response.status_code=tracing::field::Empty, otel.status_code=tracing::field::Empty);
        if !span.is_disabled() {
            let context = span.context();
            global::get_text_map_propagator(|p| {
                p.inject_context(&context, &mut TraceHeaders(req.headers_mut()))
            });
        }
        let result = self.execute(req, limit).instrument(span.clone()).await;
        if let Ok(reply) = &result {
            span.record("http.response.status_code", reply.status.as_u16());
        }
        if !result.as_ref().is_ok_and(|reply| reply.status.is_success()) {
            span.record("otel.status_code", "ERROR");
        }
        result
    }
    async fn execute(&self, req: reqwest::Request, limit: usize) -> Result<Reply> {
        let anonymous_get = req.method() == Method::GET
            && req.body().is_none()
            && ["authorization", "cookie", "cache-control", "pragma", "dpop"]
                .iter()
                .all(|k| !req.headers().contains_key(*k));
        let mut response = self.inner.execute(req).await.map_err(|e| {
            if e.is_timeout() {
                Error::upstream("request timed out")
            } else {
                Error::upstream("HTTP request failed")
            }
        })?;
        let len = response.content_length().unwrap_or_default();
        if len > limit as u64 {
            return Err(Error::upstream("response exceeds limit"));
        }
        let mut body = BytesMut::with_capacity(len as usize);
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| Error::upstream("invalid HTTP response"))?
        {
            if body.len() + chunk.len() > limit {
                return Err(Error::upstream("response exceeds limit"));
            }
            body.extend_from_slice(&chunk);
        }
        Ok(Reply {
            status: response.status(),
            headers: std::mem::take(response.headers_mut()),
            body: body.freeze(),
            anonymous_get,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ssrf_ranges_and_unmapping() {
        let guard = Guard::new(&Config::default()).unwrap();
        for url in [
            "https://127.1/x",
            "https://[::ffff:127.0.0.1]/",
            "https://[::1]/",
            "https://169.254.169.254/",
            "https://10.1.1.1",
            "https://100.64.0.1",
            "https://192.0.2.1",
            "https://[2002:1::1]",
            "http://public.nl",
            "https://user:pw@public.nl",
            "file:///etc/hosts",
        ] {
            assert!(guard.url(&Url::parse(url).unwrap()).is_err(), "{url}")
        }
        assert!(guard.check("1.1.1.1".parse().unwrap()));
    }
    #[tokio::test]
    async fn private_exception_cannot_override_deny() {
        let (_, cfg) = Config::load(
            [
                "config",
                "--http.client.allowedinternalcidrs=10.0.0.0/8,169.254.0.0/16",
                "--http.client.deniedcidrs=10.2.0.0/16",
            ]
            .map(String::from),
            [],
        )
        .await
        .unwrap();
        let g = Guard::new(&cfg).unwrap();
        assert!(g.check("10.1.0.1".parse().unwrap()));
        assert!(!g.check("10.2.3.4".parse().unwrap()));
        assert!(!g.check("169.254.169.254".parse().unwrap()));
    }
}
