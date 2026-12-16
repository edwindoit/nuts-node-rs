use super::*;
use nuts_core::timestamp;
use nuts_crypto::KeyStore;
use nuts_pki::Pki;
use nuts_vdr::Vdr;

const SERVICE: &str = "test:directory";
fn spec() -> Value {
    json!({"id":SERVICE,"endpoint":"https://example.org/discovery/test:directory","did_methods":["web"],
        "presentation_max_validity":600,
        "presentation_definition":{"id":"parameters","input_descriptors":[{"id":"registration",
        "constraints":{"fields":[{"id":"address","path":["$.credentialSubject.authServerURL"]}]}}]}})
}
async fn setup() -> Result<(tempfile::TempDir, Discovery, String)> {
    let dir = tempfile::tempdir()?;
    fs::write(dir.path().join("test.json"), spec().to_string()).await?;
    let (_, cfg) = Config::load(
        vec![
            "server".into(),
            "--strictmode=false".into(),
            "--url=https://example.org".into(),
            format!("--datadir={}", dir.path().display()),
            format!("--discovery.definitions.directory={}", dir.path().display()),
            format!("--discovery.server.ids={SERVICE}"),
            "--discovery.client.refreshinterval=0s".into(),
        ],
        [],
    )
    .await?;
    let db = Store::memory().await?;
    let http = Outbound::new(&cfg).await?;
    let keys = KeyStore::open(&cfg, db.clone()).await?;
    let vdr = Vdr::new(
        &cfg,
        db.clone(),
        keys,
        Pki::from_config(&cfg).await?,
        http.clone(),
    )?;
    vdr.create(Some("test")).await?;
    let did = vdr.subject_did("test").await?;
    let vcr = Vcr::new(&cfg, db.clone(), vdr, http.clone()).await?;
    Ok((dir, Discovery::new(&cfg, db, vcr, http).await?, did))
}
async fn presentation(
    d: &Discovery,
    did: &str,
    domain: &str,
    ttl: i64,
    target: Option<&str>,
) -> Result<Value> {
    let mut opts = json!({"format":"jwt_vp","includeHolder":true,"domain":domain,"expires":timestamp(now()+ttl)?});
    let credentials = if let Some(id) = target {
        opts["type"] = RETRACTION.into();
        opts["additionalClaims"] = json!({"retract_jti":id});
        vec![]
    } else {
        vec![d.0.vcr.self_attested(
            did,
            REGISTRATION,
            json!({"authServerURL":"https://example.org/oauth2/test","name":"A%B"}),
        )?]
    };
    d.0.vcr.present(did, &credentials, &opts).await
}
#[tokio::test]
async fn atomic_replay_and_retraction() -> Result<()> {
    let (_dir, d, did) = setup().await?;
    let s = d.service(SERVICE)?;
    let vp = presentation(&d, &did, SERVICE, 300, None).await?;
    let concurrent = futures::future::join_all((0..12).map(|_| d.register(s, vp.clone()))).await;
    assert_eq!(concurrent.iter().filter(|r| r.is_ok()).count(), 1);
    let initial = d.delta(s, 0).await?;
    assert_eq!(initial.timestamp, 1);
    assert_eq!(initial.entries.len(), 1);
    let wrong = presentation(&d, &did, SERVICE, 300, Some("absent")).await?;
    assert!(d.register(s, wrong).await.is_err());
    assert_eq!(d.cursor(s).await?.1, 1);
    let (id, _) = d.current(s, &did).await?.unwrap();
    let target = presentation(&d, &did, SERVICE, 300, Some(&id)).await?;
    d.register(s, target).await?;
    assert!(d.register(s, vp).await.is_err());
    let after = d.delta(s, 1).await?;
    assert_eq!(after.timestamp, 2);
    assert_eq!(after.seed, initial.seed);
    assert_eq!(after.entries.len(), 1);
    assert!(d.search(s, BTreeMap::new()).await?.is_empty());
    assert!(d.current(s, &did).await?.is_none());
    Ok(())
}
#[tokio::test]
async fn restored_proof_reappears_once_after_cursor_advanced() -> Result<()> {
    let (_dir, d, did) = setup().await?;
    let s = d.service(SERVICE)?;
    let vp = presentation(&d, &did, SERVICE, 300, None).await?;
    d.register(s, vp.clone()).await?;
    let id: String =
        sqlx::query_scalar("UPDATE discovery_presentation SET validated=0 RETURNING id")
            .fetch_one(d.0.db.write_pool())
            .await?;
    let before = d.delta(s, 0).await?;
    assert_eq!(before.timestamp, 1);
    assert!(before.entries.is_empty() && d.search(s, BTreeMap::new()).await?.is_empty());
    tokio::try_join!(d.revalidate(s), d.revalidate(s))?;
    d.restore_validity(s, &id).await?;
    let page = d.delta(s, before.timestamp).await?;
    assert_eq!(page.timestamp, 2);
    assert_eq!(page.entries[&2], vp);
    assert!(d.register(s, vp).await.is_err());
    Ok(())
}
#[tokio::test]
async fn expiry_pruning_and_bound_search() -> Result<()> {
    let (_dir, d, did) = setup().await?;
    let s = d.service(SERVICE)?;
    let vp = presentation(&d, &did, SERVICE, 300, None).await?;
    d.register(s, vp).await?;
    for (name, expected) in [
        ("*", 1),
        ("A%*", 1),
        ("*B", 1),
        ("A_B", 0),
        ("A_*", 0),
        ("A' OR 1=1 --", 0),
    ] {
        let found = d
            .search(
                s,
                BTreeMap::from([("credentialSubject.name".into(), name.to_string())]),
            )
            .await?;
        assert_eq!(found.len(), expected, "{name}");
    }
    sqlx::query("UPDATE discovery_presentation SET presentation_expiration=$1")
        .bind(now())
        .execute(d.0.db.write_pool())
        .await?;
    assert!(d.search(s, BTreeMap::new()).await?.is_empty());
    assert!(d.delta(s, 0).await?.entries.is_empty());
    d.prune().await?;
    for table in [
        "discovery_presentation",
        "discovery_credential",
        "credential",
        "credential_prop",
        "nuts_discovery_details",
    ] {
        let count: i64 = sqlx::query_scalar(&format!("SELECT COUNT(*) FROM {table}"))
            .fetch_one(d.0.db.pool())
            .await?;
        assert_eq!(count, 0, "{table}");
    }
    Ok(())
}
#[tokio::test]
async fn invalid_registrations_do_not_advance_clock() -> Result<()> {
    let (_dir, d, did) = setup().await?;
    let s = d.service(SERVICE)?;
    for (domain, time) in [(SERVICE, 900), ("other", 300)] {
        let vp = presentation(&d, &did, domain, time, None).await?;
        assert!(d.register(s, vp).await.is_err());
    }
    for raw in [
        json!({"type":"VerifiablePresentation"}),
        Value::String("x".repeat(MAX_VP + 1)),
    ] {
        assert!(d.register(s, raw).await.is_err());
    }
    let vc =
        d.0.vcr
            .self_attested(&did, REGISTRATION, json!({"unused":"wrong"}))?;
    let wrong=d.0.vcr.present(&did,&[vc],&json!({"format":"jwt_vp","domain":SERVICE,"includeHolder":true,"expires":timestamp(now()+100)?})).await?;
    assert!(d.register(s, wrong).await.is_err());
    assert_eq!(d.cursor(s).await?, ("".into(), 0));
    let mut def = spec();
    def["did_methods"] = json!(["key"]);
    let key = Service::parse(&d.0.http, def)?;
    assert!(!key.accepts(&did));
    let mut def = spec();
    def["endpoint"] = "http://169.254.169.254/internal".into();
    assert!(Service::parse(&d.0.http, def).is_err());
    Ok(())
}
