#![forbid(unsafe_code)]
//! Certificate validation and atomic, authenticated denylist updates.
mod crl;
mod tls;
use arc_swap::ArcSwap;
use base64::{Engine, engine::general_purpose::STANDARD};
use nuts_core::{Config, Error, Outbound, Result, now};
use nuts_crypto::{Compact, PublicKey, strict_json};
use rustls_pki_types::{CertificateDer, SubjectPublicKeyInfoDer, UnixTime, pem::PemObject};
use serde::Deserialize;
use serde_json::Value;
use std::{collections::HashSet, sync::Arc, time::Duration};
use x509_parser::prelude::*;

#[derive(Clone, Deserialize, Eq, Hash, PartialEq)]
struct Entry {
    issuer: String,
    serialnumber: String,
    jwkthumbprint: String,
}
#[derive(Default)]
struct Snapshot {
    updated: i64,
    entries: HashSet<Entry>,
}
struct Settings {
    crls: crl::Registry,
    http: Outbound,
    url: String,
    signer: Option<PublicKey>,
    max_age: i64,
    softfail: bool,
    current: ArcSwap<Snapshot>,
}
#[derive(Clone)]
pub struct Pki(Arc<Settings>);

fn bad() -> Error {
    Error::invalid("invalid certificate chain")
}

pub fn parse(der: &[u8]) -> Result<X509Certificate<'_>> {
    let (rem, cert) = parse_x509_certificate(der).map_err(|_| bad())?;
    if !rem.is_empty() {
        return Err(bad());
    }
    Ok(cert)
}

pub fn x5c(header: &Value) -> Result<Vec<Vec<u8>>> {
    let list = header
        .get("x5c")
        .and_then(Value::as_array)
        .filter(|c| (2..=10).contains(&c.len()))
        .ok_or_else(|| Error::invalid("missing or invalid x5c chain"))?;
    let chain = list
        .iter()
        .map(|cert| {
            let s = cert.as_str().filter(|s| s.len() <= 32768).ok_or_else(bad)?;
            STANDARD.decode(s).map_err(|_| bad())
        })
        .collect::<Result<Vec<_>>>()?;
    if let Some(thumbprint) = header.get("x5t#S256")
        && thumbprint
            .as_str()
            .is_none_or(|s| !nuts_core::secret_eq(s, &nuts_core::digest(&chain[0])))
    {
        return Err(bad());
    }
    Ok(chain)
}

impl Pki {
    pub async fn from_config(cfg: &Config) -> Result<Self> {
        let url = cfg.get("pki.denylist.url").to_string();
        let signer = if url.is_empty() {
            None
        } else {
            let pem = cfg.get("pki.denylist.trustedsigner").replace("\\n", "\n");
            let der = SubjectPublicKeyInfoDer::from_pem_slice(pem.as_bytes())
                .map_err(|_| Error::invalid("invalid denylist signer"))?;
            let key = PublicKey::from_spki(&der)?;
            if !matches!(key, PublicKey::Ed25519(_)) {
                return Err(Error::invalid("expected Ed25519 denylist signer"));
            }
            Some(key)
        };
        Ok(Self(Arc::new(Settings {
            crls: crl::Registry::default(),
            // No client identities or protocol secrets go to distribution points.
            http: Outbound::new(cfg).await?,
            url,
            signer,
            max_age: (cfg.integer("pki.maxupdatefailhours") * 3600) as i64,
            softfail: cfg.flag("pki.softfail"),
            current: ArcSwap::from_pointee(Snapshot::default()),
        })))
    }
    pub fn enabled(&self) -> bool {
        self.0.signer.is_some()
    }
    pub fn stale(&self) -> bool {
        self.enabled() && self.0.current.load().updated < now() - self.0.max_age
    }
    pub fn install(&self, encoded: &str) -> Result<()> {
        let signer = self
            .0
            .signer
            .as_ref()
            .ok_or_else(|| Error::invalid("denylist disabled"))?;
        let signed = Compact::parse(encoded.trim())?;
        if signed.alg()? != "EdDSA" {
            return Err(Error::invalid("denylist signature algorithm"));
        }
        let data = signed.verify(signer)?;
        let entries: Vec<Entry> = serde_json::from_value(strict_json(&data)?)?;
        if entries
            .iter()
            .any(|e| e.serialnumber.is_empty() || e.issuer.is_empty() || e.jwkthumbprint.is_empty())
        {
            return Err(Error::invalid("invalid denylist entry"));
        }
        self.0.current.store(Arc::new(Snapshot {
            updated: now(),
            entries: entries.into_iter().collect(),
        }));
        Ok(())
    }
    pub async fn refresh(&self) -> Result<()> {
        if !self.enabled() {
            return Ok(());
        }
        let reply = tokio::time::timeout(Duration::from_secs(10), self.0.http.get(&self.0.url))
            .await
            .map_err(|_| Error::upstream("denylist timeout"))??
            .success()?;
        self.install(
            std::str::from_utf8(&reply.body)
                .map_err(|_| Error::invalid("invalid denylist encoding"))?,
        )
    }
    pub async fn maintain(self) {
        tokio::join!(self.maintain_denylist(), self.0.crls.maintain(&self.0.http));
    }
    async fn maintain_denylist(&self) {
        if !self.enabled() {
            return;
        }
        loop {
            let wait = match self.refresh().await {
                Ok(()) => 3600,
                Err(_) => {
                    tracing::warn!("signed denylist refresh failed, retaining prior version");
                    60
                }
            };
            tokio::time::sleep(Duration::from_secs(wait)).await;
        }
    }
    pub fn check(&self, der: &[u8]) -> Result<()> {
        if !self.enabled() {
            return Ok(());
        }
        let state = self.0.current.load();
        if !self.0.softfail && state.updated < now() - self.0.max_age {
            return Err(Error::forbidden("certificate status unavailable"));
        }
        if state.entries.is_empty() {
            return Ok(());
        }
        let cert = parse(der)?;
        let id = Entry {
            issuer: go_name(cert.issuer()),
            serialnumber: cert.serial.to_str_radix(10),
            jwkthumbprint: PublicKey::from_spki(cert.public_key().raw)?.thumbprint(),
        };
        if state.entries.contains(&id) {
            return Err(Error::forbidden("certificate is denylisted"));
        }
        Ok(())
    }
    /// Validate a leaf-first chain up to its self-signed CA. The caller must
    /// independently bind a CA to a trusted DID fingerprint. This method
    /// alone does not make the supplied root an application trust anchor.
    pub async fn verify_pinned_chain(&self, chain: &[Vec<u8>], pinned: usize) -> Result<PublicKey> {
        let key = self.verify_path(chain, pinned)?;
        self.check_crls(chain).await?;
        Ok(key)
    }
    fn verify_path(&self, chain: &[Vec<u8>], pinned: usize) -> Result<PublicKey> {
        if !(2..=10).contains(&chain.len()) || pinned == 0 || pinned >= chain.len() {
            return Err(bad());
        }
        let certs = chain.iter().map(|v| parse(v)).collect::<Result<Vec<_>>>()?;
        for (i, c) in certs.iter().enumerate() {
            if !c.validity().is_valid()
                || c.is_ca() != (i > 0)
                || (i > 0
                    && c.key_usage()
                        .map_err(|_| bad())?
                        .is_some_and(|ku| !ku.value.key_cert_sign()))
            {
                return Err(bad());
            }
            if i > 0 && certs[i - 1].issuer() != c.subject() {
                return Err(bad());
            }
            self.check(&chain[i])?;
        }
        let root = certs.last().ok_or_else(bad)?;
        if root.issuer() != root.subject() {
            return Err(bad());
        }
        root.verify_signature(None).map_err(|_| bad())?;
        let ders = chain
            .iter()
            .map(|der| CertificateDer::from(der.as_slice()))
            .collect::<Vec<_>>();
        let anchors = [
            webpki::anchor_from_trusted_cert(ders.last().ok_or_else(bad)?).map_err(|_| bad())?,
        ];
        let leaf = webpki::EndEntityCert::try_from(&ders[0]).map_err(|_| bad())?;
        let middle = &ders[1..ders.len() - 1];
        let path = leaf
            .verify_for_usage(
                webpki::ALL_VERIFICATION_ALGS,
                &anchors,
                middle,
                UnixTime::now(),
                webpki::KeyUsage::server_auth(),
                None,
                None,
            )
            .map_err(|_| bad())?;
        if !path
            .intermediate_certificates()
            .map(|c| c.der())
            .eq(middle.iter().cloned())
        {
            return Err(bad());
        }
        PublicKey::from_spki(certs[0].public_key().raw)
    }
}

// Go's pkix.Name.String normalizes the order before RFC 2253 escaping.
fn go_name(name: &X509Name<'_>) -> String {
    let fields = [
        ("2.5.4.5", "SERIALNUMBER"),
        ("2.5.4.3", "CN"),
        ("2.5.4.11", "OU"),
        ("2.5.4.10", "O"),
        ("2.5.4.17", "POSTALCODE"),
        ("2.5.4.9", "STREET"),
        ("2.5.4.7", "L"),
        ("2.5.4.8", "ST"),
        ("2.5.4.6", "C"),
    ];
    let mut parts = Vec::new();
    for (oid, key) in fields {
        let group = name
            .iter_attributes()
            .filter(|a| a.attr_type().to_id_string() == oid)
            .filter_map(|a| a.as_str().ok())
            .map(|s| {
                let mut out = format!("{key}=");
                for (i, c) in s.char_indices() {
                    if matches!(c, ',' | '+' | '"' | '\\' | '<' | '>' | ';')
                        || (i == 0 && c == '#')
                        || (c == ' ' && (i == 0 || i + 1 == s.len()))
                    {
                        out.push('\\')
                    }
                    out.push(c);
                }
                out
            })
            .collect::<Vec<_>>();
        if !group.is_empty() {
            parts.push(group.join("+"))
        }
    }
    parts.join(",")
}

#[cfg(test)]
mod tests {
    use super::*;
    use nuts_crypto::{Algorithm, PrivateKey};
    use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair};
    use serde_json::json;
    #[tokio::test]
    async fn forged_update_cannot_erase_a_revocation() {
        let mut ca = CertificateParams::default();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca.distinguished_name.push(DnType::CommonName, "Test CA");
        let root = CertifiedIssuer::self_signed(ca, KeyPair::generate().unwrap()).unwrap();
        let leaf = CertificateParams::new(vec!["site.test".into()])
            .unwrap()
            .signed_by(&KeyPair::generate().unwrap(), &root)
            .unwrap();
        let chain = vec![leaf.der().to_vec(), root.as_ref().der().to_vec()];
        let signer = PrivateKey::generate(Algorithm::Ed25519).await.unwrap();
        let pki = Pki(Arc::new(Settings {
            crls: crl::Registry::default(),
            http: Outbound::new(&Config::default()).await.unwrap(),
            signer: Some(signer.public()),
            url: String::new(),
            max_age: 3600,
            softfail: true,
            current: ArcSwap::from_pointee(Snapshot::default()),
        }));
        let pubkey = pki.verify_pinned_chain(&chain, 1).await.unwrap();
        let cert = parse(&chain[0]).unwrap();
        let entries = json!([{"issuer":"CN=Test CA","serialnumber":cert.serial.to_str_radix(10),"jwkthumbprint":pubkey.thumbprint()}]);
        pki.install(
            &signer
                .jws(json!({}), &serde_json::to_vec(&entries).unwrap(), false)
                .unwrap(),
        )
        .unwrap();
        let rogue = PrivateKey::generate(Algorithm::Ed25519).await.unwrap();
        assert!(
            pki.install(&rogue.jws(json!({}), b"[]", false).unwrap())
                .is_err()
        );
        assert_eq!(
            pki.verify_pinned_chain(&chain, 1)
                .await
                .unwrap_err()
                .status
                .as_u16(),
            403
        );
        assert!(pki.verify_pinned_chain(&chain, 0).await.is_err());
        let mut invalid = chain.clone();
        invalid[0][12] ^= 1;
        assert!(pki.verify_pinned_chain(&invalid, 1).await.is_err());
    }
}
