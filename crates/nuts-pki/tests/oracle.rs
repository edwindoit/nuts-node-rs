#![forbid(unsafe_code)]
//! Verify the original test identities with a list independently signed by Go.
use nuts_core::Config;
use nuts_pki::Pki;
use rustls_pki_types::{CertificateDer, pem::PemObject};
use serde::Deserialize;
use std::{path::PathBuf, process::Command};

#[derive(Deserialize)]
struct Document {
    trusted: String,
    signed: String,
}

#[tokio::test]
#[ignore = "uses the pinned e2e identities and the local Go denylist signer"]
async fn original_denylist_identities() {
    let root = PathBuf::from(std::env::var("REF").unwrap()).join("e2e-tests/denylist");
    let tools = PathBuf::from(std::env::var("NUTS_TOOLS").unwrap());
    let blocked = root.join("client-blocked.crt");
    let output = Command::new(tools.join("sign-denylist"))
        .arg(&blocked)
        .output()
        .unwrap();
    assert!(output.status.success());
    let doc: Document = serde_json::from_slice(&output.stdout).unwrap();
    let (_, cfg) = Config::load(
        [
            "server",
            "--url=https://node.test",
            "--strictmode=false",
            "--pki.softfail=false",
        ]
        .map(str::to_owned),
        [("NUTS_PKI_DENYLIST_TRUSTEDSIGNER".into(), doc.trusted)],
    )
    .await
    .unwrap();
    let pki = Pki::from_config(&cfg).await.unwrap();
    let allowed = CertificateDer::from_pem_file(root.join("client-allowed.crt")).unwrap();
    let blocked = CertificateDer::from_pem_file(blocked).unwrap();
    assert!(pki.check(&allowed).is_err());
    pki.install(&doc.signed).unwrap();
    for _ in 0..20 {
        pki.check(&allowed).unwrap();
        assert_eq!(
            pki.check(&blocked).unwrap_err().detail,
            "certificate is denylisted"
        );
    }
}
