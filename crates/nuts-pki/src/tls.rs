use crate::Pki;
use nuts_core::{Config, Error, Result};
use rustls::{
    ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
    client::{
        WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime, pem::PemObject};
use std::sync::Arc;
use zeroize::Zeroizing;

struct CheckedServer {
    standard: Arc<WebPkiServerVerifier>,
    pki: Pki,
}
impl std::fmt::Debug for CheckedServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CheckedServer")
    }
}
impl ServerCertVerifier for CheckedServer {
    fn verify_server_cert(
        &self,
        end: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        time: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let result =
            self.standard
                .verify_server_cert(end, intermediates, server_name, ocsp, time)?;
        for cert in std::iter::once(end).chain(intermediates) {
            self.pki.check(cert).map_err(|_| {
                rustls::Error::InvalidCertificate(rustls::CertificateError::Revoked)
            })?;
        }
        Ok(result)
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.standard.verify_tls12_signature(message, cert, dss)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.standard.verify_tls13_signature(message, cert, dss)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.standard.supported_verify_schemes()
    }
}
impl Pki {
    pub async fn tls(&self, cfg: &Config) -> Result<ClientConfig> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let path = cfg.get("tls.truststorefile");
        if !path.is_empty()
            && (path != "./config/ssl/truststore.pem" || tokio::fs::try_exists(path).await?)
        {
            let data = tokio::fs::read(path).await?;
            for cert in CertificateDer::pem_slice_iter(&data) {
                roots
                    .add(cert.map_err(|_| Error::invalid("invalid trust store"))?)
                    .map_err(|_| Error::invalid("invalid CA"))?;
            }
        }
        let standard =
            WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                .build()
                .map_err(|_| Error::internal())?;
        // Rustls requires this builder for an additional post-validation check.
        // Every handshake and certificate is first verified by WebPKI.
        let builder = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|_| Error::internal())?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(CheckedServer {
                standard,
                pki: self.clone(),
            }));
        if cfg.get("tls.certfile").is_empty() {
            return Ok(builder.with_no_client_auth());
        }
        let pem = tokio::fs::read(cfg.get("tls.certfile")).await?;
        let chain = CertificateDer::pem_slice_iter(&pem)
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|_| Error::invalid("invalid TLS certificates"))?;
        let key = Zeroizing::new(tokio::fs::read(cfg.get("tls.certkeyfile")).await?);
        let key = PrivateKeyDer::from_pem_slice(&key)
            .map_err(|_| Error::invalid("invalid TLS private key"))?;
        builder
            .with_client_auth_cert(chain, key)
            .map_err(|_| Error::invalid("TLS certificate mismatch"))
    }
}
