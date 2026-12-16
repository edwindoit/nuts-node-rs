use super::*;
use nuts_core::Config;
use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams, CertifiedIssuer,
    CrlDistributionPoint, DnType, IsCa, KeyIdMethod, KeyPair, KeyUsagePurpose, RevokedCertParams,
};
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

type Ca = CertifiedIssuer<'static, KeyPair>;
fn ca() -> Ca {
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, "Revocation test CA");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap()
}
fn leaf(ca: &Ca, endpoint: &str, id: u64) -> Vec<Vec<u8>> {
    let mut params = CertificateParams::new(vec!["node.test".into()]).unwrap();
    params.serial_number = Some(id.into());
    params.crl_distribution_points.push(CrlDistributionPoint {
        uris: vec![endpoint.into()],
    });
    let cert = params.signed_by(&KeyPair::generate().unwrap(), ca).unwrap();
    vec![cert.der().to_vec(), ca.as_ref().der().to_vec()]
}
fn list(ca: &Ca, t: i64, number: u64, revoked: &[u64]) -> Vec<u8> {
    let time = OffsetDateTime::from_unix_timestamp(t).unwrap();
    CertificateRevocationListParams {
        this_update: time,
        next_update: time + Duration::from_secs(3600),
        crl_number: number.into(),
        issuing_distribution_point: None,
        revoked_certs: revoked
            .iter()
            .map(|n| RevokedCertParams {
                serial_number: (*n).into(),
                revocation_time: time,
                reason_code: None,
                invalidity_date: None,
            })
            .collect(),
        key_identifier_method: KeyIdMethod::Sha256,
    }
    .signed_by(ca)
    .unwrap()
    .der()
    .to_vec()
}
async fn policy(softfail: bool) -> Pki {
    let (_, cfg) = Config::load(
        [
            "server",
            "--strictmode=false",
            "--url=https://node.test",
            "--pki.denylist.url=",
            if softfail {
                "--pki.softfail=true"
            } else {
                "--pki.softfail=false"
            },
        ]
        .map(str::to_owned),
        [],
    )
    .await
    .unwrap();
    Pki::from_config(&cfg).await.unwrap()
}
#[test]
fn rejects_bad_signatures_issuer_confusion_and_rollback() {
    let issuer = ca();
    let der = issuer.as_ref().der();
    let t = now() - 60;
    let valid = list(&issuer, t, 10, &[1, 2]);
    let parsed = List::parse(&valid, der).unwrap();
    let invalid = list(&ca(), t, 10, &[1]);
    assert!(List::parse(&invalid, der).is_err());
    let mut forged = valid.clone();
    *forged.last_mut().unwrap() ^= 1;
    assert!(List::parse(&forged, der).is_err());
    assert!(List::parse(&[valid.as_slice(), &[0]].concat(), der).is_err());
    assert!(List::parse(&list(&issuer, now() + 3600, 11, &[]), der).is_err());
    for (number, issued) in [(9, t + 1), (11, t - 1), (10, t)] {
        assert!(
            !List::parse(&list(&issuer, issued, number, &[]), der)
                .unwrap()
                .replaces(&parsed)
        );
    }
    assert!(List::parse(&valid, der).unwrap().replaces(&parsed));
    assert!(
        List::parse(&list(&issuer, t + 10, 11, &[1, 2, 3]), der)
            .unwrap()
            .replaces(&parsed)
    );
}

#[tokio::test]
async fn coalesces_requests_and_preserves_known_revocations() {
    let root = ca();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/issuer.crl", listener.local_addr().unwrap());
    let ok = leaf(&root, &endpoint, 129);
    let revoked = leaf(&root, &endpoint, 128);
    let body = list(&root, now() - 10, 1, &[128]);
    let server = tokio::spawn(async move {
        let (mut client, _) = listener.accept().await.unwrap();
        drop(listener);
        let mut data = [0u8; 1024];
        let n = client.read(&mut data).await.unwrap();
        assert!(data[..n].starts_with(b"GET /issuer.crl "));
        let headers = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        client.write_all(headers.as_bytes()).await.unwrap();
        client.write_all(&body).await.unwrap();
    });
    let pki = policy(false).await;
    assert!(
        pki.check_cached_crls(&parse(&ok[0]).unwrap(), &ok[1])
            .is_err()
    );
    let mut tasks = tokio::task::JoinSet::new();
    for i in 0..24 {
        let instance = pki.clone();
        let chain = if i % 2 == 0 {
            ok.clone()
        } else {
            revoked.clone()
        };
        tasks.spawn(async move {
            let result = instance.verify_pinned_chain(&chain, 1).await;
            if i % 2 == 0 {
                assert!(result.is_ok())
            } else {
                assert!(result.unwrap_err().detail.contains("revoked"))
            }
        });
    }
    tasks.join_all().await;
    server.await.unwrap();
    assert!(!pki.crls_stale());
    let source = pki
        .0
        .crls
        .sources(&parse(&ok[0]).unwrap(), &ok[1])
        .unwrap()
        .pop()
        .unwrap();
    source.due.store(0, Ordering::Release);
    assert!(pki.verify_pinned_chain(&ok, 1).await.is_ok());
    assert!(
        pki.check_cached_crls(&parse(&revoked[0]).unwrap(), &revoked[1])
            .is_err()
    );
    let mut old = List::parse(&list(&root, now() - 7200, 1, &[128]), &ok[1]).unwrap();
    old.loaded = now() - 7200;
    source.list.store(Some(Arc::new(old)));
    assert!(pki.crls_stale());
    assert!(source.check(&serial(&[129]).unwrap(), false).is_err());
    assert!(source.check(&serial(&[129]).unwrap(), true).is_ok());
    assert!(source.check(&serial(&[128]).unwrap(), true).is_err());
}
#[tokio::test]
async fn forbidden_distribution_point_is_not_contacted() {
    let chain = leaf(&ca(), "http://169.254.169.254/issuer.crl", 2);
    let strict = policy(false).await;
    assert!(strict.verify_pinned_chain(&chain, 1).await.is_err());
    assert!(strict.crls_stale());
    assert!(
        policy(true)
            .await
            .verify_pinned_chain(&chain, 1)
            .await
            .is_ok()
    );
}

#[test]
#[ignore = "uses the pinned pki/test certificates and DER lists"]
fn upstream_crl_fixtures() {
    use rustls_pki_types::{CertificateDer, pem::PemObject};
    use std::{fs, path::PathBuf};
    let d = PathBuf::from(std::env::var("REF").unwrap()).join("pki/test");
    let trust = fs::read(d.join("truststore.pem")).unwrap();
    let ca = CertificateDer::pem_slice_iter(&trust)
        .collect::<std::result::Result<Vec<_>, _>>()
        .unwrap();
    let read = |name: &str| fs::read(d.join(name)).unwrap();
    let root = List::parse(&read("RootCALatest.crl"), &ca[3]).unwrap();
    let a = List::parse(&read("IntermediateCAALatest.crl"), &ca[0]).unwrap();
    let c = List::parse(&read("IntermediateCACLatest.crl"), &ca[2]).unwrap();
    let id = |der: &[u8]| serial(parse(der).unwrap().raw_serial()).unwrap();
    assert!(root.serials.contains(&id(&ca[1])));
    assert!(!root.serials.contains(&id(&ca[0])));
    for (path, revoked) in [("A-valid.pem", false), ("A-revoked.pem", true)] {
        let leaf = CertificateDer::from_pem_slice(&read(path)).unwrap();
        assert_eq!(a.serials.contains(&id(&leaf)), revoked);
    }
    assert!(c.expires < now());
}
