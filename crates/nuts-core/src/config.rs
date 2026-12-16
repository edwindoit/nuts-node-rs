use crate::{Error, Result};
use serde_yaml_ng::Value;
use std::{
    collections::BTreeMap,
    fmt,
    path::{Path, PathBuf},
    time::Duration,
};
use url::Url;
use zeroize::Zeroizing;

const DEFAULT_FILE: &str = "./config/nuts.yaml";
const DISCOVERY_REFRESH: &str = "discovery.client.refreshinterval";
const LEGACY_REFRESH: &str = "discovery.client.refresh_interval";
const DEFAULTS: &[(&str, &str)] = &[
    ("configfile", DEFAULT_FILE),
    ("strictmode", "true"),
    ("url", ""),
    ("datadir", "./data"),
    ("didmethods", "web"),
    ("verbosity", "info"),
    ("loggerformat", "text"),
    ("internalratelimiter", "true"),
    ("httpclient.timeout", "30s"),
    ("http.internal.address", "127.0.0.1:8081"),
    ("http.public.address", ":8080"),
    ("http.internal.auth.type", ""),
    ("http.internal.auth.authorizedkeyspath", ""),
    ("http.internal.auth.audience", ""),
    ("http.log", "metadata"),
    ("http.clientipheader", "X-Forwarded-For"),
    ("http.cache.maxbytes", "10485760"),
    ("http.client.allowedinternalcidrs", ""),
    ("http.client.deniedcidrs", ""),
    ("crypto.storage", ""),
    ("storage.sql.connection", ""),
    ("storage.sql.maxconnections", "16"),
    (
        "pki.denylist.url",
        "https://cdn.jsdelivr.net/gh/nuts-foundation/denylist@main/denylist/denylist.jws",
    ),
    (
        "pki.denylist.trustedsigner",
        "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAmKjcSOrKOJR2cYd6UNbemNeusvjs930Y4nCIZ1R2zCI=\n-----END PUBLIC KEY-----",
    ),
    ("pki.softfail", "true"),
    ("pki.maxupdatefailhours", "4"),
    ("tls.truststorefile", "./config/ssl/truststore.pem"),
    ("tls.certfile", ""),
    ("tls.certkeyfile", ""),
    ("auth.clockskew", "5000"),
    ("auth.accesstokenlifespan", "60"),
    ("auth.authorizationendpoint.enabled", "false"),
    ("discovery.server.ids", ""),
    (DISCOVERY_REFRESH, "10m"),
    (LEGACY_REFRESH, "0s"),
    ("discovery.definitions.directory", "./config/discovery"),
    ("jsonld.contexts.localmapping", ""),
    (
        "jsonld.contexts.remoteallowlist",
        "https://schema.org,https://www.w3.org/2018/credentials/v1,https://w3c-ccg.github.io/lds-jws2020/contexts/lds-jws2020-v1.json,https://w3id.org/vc/status-list/2021/v1",
    ),
    ("policy.directory", "./config/policy"),
    ("policy.url", ""),
    ("vcr.openid4vci.definitionsdir", ""),
    ("vcr.openid4vci.enabled", "true"),
    ("vcr.openid4vci.timeout", "30s"),
    ("tracing.endpoint", ""),
    ("tracing.insecure", "false"),
    ("tracing.servicename", ""),
];
const CLIENT: &[(&str, &str)] = &[
    ("address", "localhost:8081"),
    ("token", ""),
    ("token-file", ""),
    ("timeout", "10s"),
    ("verbosity", "info"),
    ("expiration", ""),
    ("v2", "true"),
    ("metadata", "false"),
    ("document", "false"),
    ("publish", "false"),
    ("visibility", "private"),
];

#[derive(PartialEq, Eq, Debug)]
pub enum Command {
    Server,
    Config,
    Help,
    Version,
    Client(Vec<String>),
}

#[derive(Clone)]
pub struct Config {
    options: BTreeMap<String, Zeroizing<String>>,
}
impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Config([redacted])")
    }
}
impl fmt::Display for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "Current system config")?;
        for (k, v) in &self.options {
            let display = match k.as_str() {
                "storage.sql.connection" | "token" | "token-file" => "(redacted)",
                "url" | "policy.url" | "pki.denylist.url" | "tracing.endpoint"
                    if v.contains(['?', '#'])
                        || (v.contains('@')
                            && Url::parse(v).ok().is_none_or(|url| {
                                !url.username().is_empty() || url.password().is_some()
                            })) =>
                {
                    "(redacted)"
                }
                _ if k.contains("password") || k.contains("secret") => "(redacted)",
                _ => v.as_str(),
            };
            writeln!(f, "{k} -> {display}")?;
        }
        Ok(())
    }
}
impl Default for Config {
    fn default() -> Self {
        Self::from_defaults(DEFAULTS)
    }
}
impl Config {
    fn from_defaults(defaults: &[(&str, &str)]) -> Self {
        Self {
            options: defaults
                .iter()
                .map(|(k, v)| (k.to_string(), Zeroizing::new(v.to_string())))
                .collect(),
        }
    }
    pub fn get(&self, key: &str) -> &str {
        self.options
            .get(key)
            .map(|s| s.as_str())
            .unwrap_or_default()
    }
    pub fn flag(&self, key: &str) -> bool {
        self.get(key) == "true"
    }
    pub fn strict(&self) -> bool {
        self.flag("strictmode")
    }
    pub fn url(&self) -> &str {
        self.get("url").trim_end_matches('/')
    }
    pub fn datadir(&self) -> PathBuf {
        PathBuf::from(self.get("datadir"))
    }
    pub fn list<'a>(&'a self, key: &str) -> impl Iterator<Item = &'a str> {
        self.get(key)
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }
    pub fn integer(&self, key: &str) -> u64 {
        // Numeric entries are checked when the configuration is loaded.
        self.get(key).parse().unwrap_or_default()
    }
    pub fn duration(&self, key: &str) -> Result<Duration> {
        crate::duration::parse(self.get(key))
            .filter(|v| {
                (!v.is_zero() || matches!(key, DISCOVERY_REFRESH | LEGACY_REFRESH))
                    && *v <= Duration::from_secs(86400)
            })
            .ok_or_else(|| Error::invalid(format!("invalid duration for {key}")))
    }
    /// discovery/module.go uses the deprecated setting only when the
    /// current interval is explicitly zero. YAML order must not affect it.
    pub fn discovery_interval(&self) -> Result<Duration> {
        let refresh = self.duration(DISCOVERY_REFRESH)?;
        let legacy = self.duration(LEGACY_REFRESH)?;
        Ok(if refresh.is_zero() { legacy } else { refresh })
    }
    pub fn address(&self, key: &str) -> String {
        let v = self.get(key);
        if v.starts_with(':') {
            format!("0.0.0.0{v}")
        } else {
            v.to_owned()
        }
    }
    pub fn help() -> String {
        let mut out = String::from(
            "nuts-node COMMAND [flags]\n\n\
            server                            Start the public and internal listeners\n\
            config                            Print the redacted configuration\n\
            status                            Print node diagnostics\n\
            vdr create-did [subject] --v2     Create a web subject and print its documents\n\
            vdr resolve DID                   Print the document and metadata\n\
            vcr issue CONTEXT TYPE DID JSON   Issue a web credential\n\
            vcr trust TYPE DID                Trust an issuer\n\
            vcr untrust TYPE DID              Remove trust in an issuer\n\
            vcr list-trusted TYPE             List trusted issuers\n\
            vcr list-untrusted TYPE           List untrusted issuers\n\
            version                           Print implementation and reference version\n\n\
            Client options include --address, --timeout, --token, --token-file and --verbosity.\n\
            Use --metadata or --document to restrict resolution output.\n\
            Use --expiration (-e) with an RFC3339 timestamp when issuing a credential.\n\
            This node manages web subjects. Publication to the legacy network is disabled.\n\n\
            Server options (YAML, NUTS_* or --key=value)\n",
        );
        for (k, _) in DEFAULTS {
            out.push_str(&format!("  --{k}\n"))
        }
        out
    }
    pub async fn load(
        args: impl IntoIterator<Item = String>,
        env: impl IntoIterator<Item = (String, String)>,
    ) -> Result<(Command, Self)> {
        let mut args = args.into_iter().peekable();
        let mut cmd = match args.next().as_deref() {
            Some("server") => Command::Server,
            Some("config") => Command::Config,
            Some("-V" | "--version" | "version") => Command::Version,
            Some("help" | "--help" | "-h") | None => Command::Help,
            Some(n @ ("status" | "vcr" | "vdr")) => Command::Client(vec![n.into()]),
            _ => return Err(Error::invalid("unknown command")),
        };
        if cmd == Command::Help {
            return Ok((cmd, Self::default()));
        }
        let client = matches!(cmd, Command::Client(_));
        let mut config = if client {
            Self::from_defaults(CLIENT)
        } else {
            Self::default()
        };
        let mut flags = Vec::new();
        while let Some(arg) = args.next() {
            if arg == "--help" || arg == "-h" {
                return Ok((Command::Help, Self::default()));
            }
            if let Command::Client(parts) = &mut cmd
                && !arg.starts_with('-')
            {
                parts.push(arg);
                continue;
            }
            let (option, value) = arg
                .split_once('=')
                .map_or((arg.as_str(), None), |(k, v)| (k, Some(v.to_owned())));
            let k = match option {
                "-e" => "expiration",
                "-v" => "visibility",
                "-p" => "publish",
                _ => option
                    .strip_prefix("--")
                    .ok_or_else(|| Error::invalid("expected --option"))?,
            };
            if !config.options.contains_key(k) {
                return Err(Error::invalid(format!("unsupported option: {k}")));
            }
            let val = if let Some(v) = value {
                v
            } else if matches!(config.get(k), "true" | "false")
                && !args.peek().is_some_and(|s| s == "false" || s == "true")
            {
                "true".into()
            } else {
                args.next()
                    .filter(|s| !s.starts_with("--"))
                    .ok_or_else(|| Error::invalid(format!("missing value for {k}")))?
            };
            flags.push((k.to_owned(), Zeroizing::new(val)));
        }
        let env = env
            .into_iter()
            .filter_map(|(k, v)| {
                let key = k.strip_prefix("NUTS_")?.to_lowercase().replace('_', ".");
                let key = if key == "token.file" {
                    "token-file".to_string()
                } else {
                    key
                };
                Some((key, Zeroizing::new(v)))
            })
            .collect::<Vec<_>>();
        if matches!(cmd, Command::Config | Command::Server) {
            let path = flags
                .iter()
                .rev()
                .chain(env.iter())
                .find(|(k, _)| k == "configfile")
                .map(|(_, v)| v.as_str())
                .unwrap_or(DEFAULT_FILE);
            if !path.is_empty() {
                match tokio::fs::read(Path::new(path)).await {
                    Ok(bytes) => config.apply_yaml(&Zeroizing::new(bytes))?,
                    Err(e) if path == DEFAULT_FILE && e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(_) => return Err(Error::invalid("cannot read configfile")),
                }
            }
        }
        for (k, v) in env.into_iter().chain(flags) {
            if let Some(slot) = config.options.get_mut(&k) {
                *slot = v;
            } else if !client && k.starts_with("http.internal.auth.") {
                return Err(Error::invalid("unknown internal auth option"));
            }
        }
        if cmd == Command::Server {
            config.validate()?
        } else if client {
            config.duration("timeout")?;
            for key in ["v2", "metadata", "document", "publish"] {
                if !matches!(config.get(key), "true" | "false") {
                    return Err(Error::invalid(format!("invalid boolean: {key}")));
                }
            }
        }
        Ok((cmd, config))
    }
    fn apply_yaml(&mut self, data: &[u8]) -> Result<()> {
        let yaml: Value = serde_yaml_ng::from_slice(data)
            .map_err(|_| Error::invalid("invalid YAML configuration"))?;
        if yaml.is_null() {
            return Ok(());
        }
        self.merge("", yaml)
    }
    fn merge(&mut self, prefix: &str, value: Value) -> Result<()> {
        if let Value::Mapping(map) = value {
            if prefix == "jsonld.contexts.localmapping" {
                let pairs = map
                    .iter()
                    .map(|(k, v)| Ok(format!("{}={}", string(k)?, string(v)?)))
                    .collect::<Result<Vec<_>>>()?;
                self.options
                    .insert(prefix.into(), Zeroizing::new(pairs.join(",")));
            } else {
                for (key, value) in map {
                    let k = string(&key)?.to_lowercase();
                    let p = if prefix.is_empty() {
                        k
                    } else {
                        format!("{prefix}.{k}")
                    };
                    self.merge(&p, value)?;
                }
            }
            return Ok(());
        }
        let key = prefix;
        let slot = self
            .options
            .get_mut(key)
            .ok_or_else(|| Error::invalid(format!("unsupported config option: {key}")))?;
        *slot = Zeroizing::new(match value {
            Value::Null => String::new(),
            Value::String(s) => s,
            Value::Number(n) => n.to_string(),
            Value::Bool(v) => v.to_string(),
            Value::Sequence(items) => items
                .iter()
                .map(string)
                .collect::<Result<Vec<_>>>()?
                .join(","),
            _ => return Err(Error::invalid("invalid configuration value")),
        });
        Ok(())
    }
    pub fn validate(&self) -> Result<()> {
        for &(key, default) in DEFAULTS {
            let v = self.get(key);
            if matches!(default, "true" | "false") && !matches!(v, "true" | "false") {
                return Err(Error::invalid(format!("invalid boolean: {key}")));
            }
            if default.parse::<u64>().is_ok() && v.parse::<u64>().is_err() {
                return Err(Error::invalid(format!("invalid integer: {key}")));
            }
        }
        self.duration("httpclient.timeout")?;
        self.duration("vcr.openid4vci.timeout")?;
        self.discovery_interval()?;
        if self.integer("auth.clockskew") > 60_000
            || !(1..=86400).contains(&self.integer("auth.accesstokenlifespan"))
            || !(1..=1024).contains(&self.integer("storage.sql.maxconnections"))
            || self.integer("pki.maxupdatefailhours") > 8760
        {
            return Err(Error::invalid(
                "invalid lifetime, clock skew, pool size or PKI limit",
            ));
        }
        if self.url().is_empty() {
            return Err(Error::invalid("'url' must be configured"));
        }
        let u = Url::parse(self.url())?;
        if !matches!(u.scheme(), "http" | "https")
            || !u.username().is_empty()
            || u.password().is_some()
            || u.query().is_some()
            || u.fragment().is_some()
        {
            return Err(Error::invalid("invalid public URL"));
        }
        if self.strict() {
            let host = u
                .domain()
                .ok_or_else(|| Error::invalid("strictmode requires a domain name"))?;
            if u.scheme() != "https"
                || matches!(
                    host.rsplit('.').next(),
                    Some(
                        "" | "corp"
                            | "example"
                            | "home"
                            | "host"
                            | "invalid"
                            | "lan"
                            | "local"
                            | "localdomain"
                            | "localhost"
                            | "test"
                    )
                )
                || ["example.com", "example.org", "example.net"]
                    .iter()
                    .any(|d| host == *d || host.ends_with(&format!(".{d}")))
            {
                return Err(Error::invalid("strictmode requires a public HTTPS URL"));
            }
            if self.get("storage.sql.connection").is_empty()
                || self.get("crypto.storage").is_empty()
            {
                return Err(Error::invalid(
                    "strictmode requires storage.sql.connection and crypto.storage",
                ));
            }
        }
        if self.get("didmethods") != "web" {
            return Err(Error::invalid("only didmethods=web can be managed"));
        }
        if !matches!(self.get("crypto.storage"), "" | "fs" | "sql") {
            return Err(Error::invalid("unsupported crypto.storage backend"));
        }
        if !matches!(self.get("http.internal.auth.type"), "" | "token_v2") {
            return Err(Error::invalid("unsupported internal authentication type"));
        }
        if !matches!(
            self.get("http.log"),
            "nothing" | "metadata" | "metadata-and-body"
        ) || !matches!(self.get("loggerformat"), "text" | "json")
            || !matches!(
                self.get("verbosity"),
                "trace" | "debug" | "info" | "warn" | "error"
            )
        {
            return Err(Error::invalid("invalid logging configuration"));
        }
        if self.get("http.internal.address").is_empty()
            || self.get("http.public.address").is_empty()
            || self.address("http.internal.address") == self.address("http.public.address")
        {
            return Err(Error::invalid("two distinct listener addresses required"));
        }
        if self.get("tls.certkeyfile").is_empty() != self.get("tls.certfile").is_empty() {
            return Err(Error::invalid(
                "both TLS certificate and private key required",
            ));
        }
        Ok(())
    }
}
fn string(v: &Value) -> Result<&str> {
    v.as_str()
        .ok_or_else(|| Error::invalid("string expected in config"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn layers_and_redaction() {
        let mut cfg = Config::default();
        cfg.apply_yaml(b"http:\n  internal:\n    address: wrong\nstorage:\n  sql:\n    connection: postgres://user:secret@db/x\ndidmethods: [web]\n").unwrap();
        assert_eq!(cfg.get("http.internal.address"), "wrong");
        assert!(!format!("{cfg:?} {cfg}").contains("secret"));
        let args = [
            "server",
            "--strictmode=false",
            "--url",
            "http://localhost:9000",
            "--http.internal.address=:9999",
        ]
        .map(String::from);
        let (_, c) = Config::load(
            args,
            [("NUTS_HTTP_INTERNAL_ADDRESS".into(), ":5000".into())],
        )
        .await
        .unwrap();
        assert_eq!(c.address("http.internal.address"), "0.0.0.0:9999");
    }
    #[tokio::test]
    async fn discovery_refresh_fallback() {
        for (primary, old, expected) in [("0", "0s", 0), ("0s", ".5s", 500), ("2s", "1s", 2000)] {
            for reverse in [false, true] {
                let mut config = Config::default();
                let mut settings = [
                    format!("refreshinterval: {primary}"),
                    format!("refresh_interval: {old}"),
                ];
                if reverse {
                    settings.reverse()
                }
                config
                    .apply_yaml(
                        format!("discovery:\n  client:\n    {}\n", settings.join("\n    "))
                            .as_bytes(),
                    )
                    .unwrap();
                assert_eq!(
                    config.discovery_interval().unwrap(),
                    Duration::from_millis(expected)
                );
            }
        }
        let (_, config) = Config::load(
            [
                "server",
                "--strictmode=false",
                "--url=http://localhost",
                "--discovery.client.refresh_interval=1s",
            ]
            .map(String::from),
            [],
        )
        .await
        .unwrap();
        assert_eq!(
            config.discovery_interval().unwrap(),
            Duration::from_secs(600)
        );
    }
    #[tokio::test]
    async fn strict_and_invalid_settings_fail_closed() {
        for flag in [
            "--strictmode=maybe",
            "--http.internal.auth.type=bogus",
            "--auth.clockskew=999999",
            "--httpclient.timeout=0s",
            "--httpclient.timeout=1w",
            "--httpclient.timeout=24h1ns",
            "--discovery.client.refresh_interval=-1s",
            "--strictmode=true",
        ] {
            assert!(
                Config::load(
                    [
                        "server",
                        "--url=http://localhost",
                        "--strictmode=false",
                        flag
                    ]
                    .map(String::from),
                    []
                )
                .await
                .is_err()
            );
        }
    }
}
