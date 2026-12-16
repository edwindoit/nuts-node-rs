use super::*;
use access::Evidence;
use nuts_pki::Pki;
use nuts_vdr::Vdr;

async fn fixture() -> Result<(tempfile::TempDir, Auth)> {
    let dir = tempfile::tempdir()?;
    let (_, cfg) = Config::load(
        vec![
            "server".into(),
            "--strictmode=false".into(),
            "--url=https://example.org".into(),
            format!("--datadir={}", dir.path().display()),
            "--policy.directory=".into(),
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
        keys.clone(),
        Pki::from_config(&cfg).await?,
        http.clone(),
    )?;
    vdr.create(Some("subject")).await?;
    let vcr = Vcr::new(&cfg, db.clone(), vdr, http.clone()).await?;
    Ok((dir, Auth::new(&cfg, db, vcr, keys, http).await?))
}
fn evidence(fields: Value) -> Evidence {
    Evidence {
        fields,
        definitions: json!({"organization":{}}),
        submissions: json!({}),
        vps: vec![],
    }
}
#[tokio::test]
async fn token_projection_and_cache_miss() -> Result<()> {
    let (_dir, a) = fixture().await?;
    let token = a
        .issue(
            "issuer",
            "client",
            "scope",
            evidence(json!({"city":"Delft"})),
            Some("thumbprint"),
        )
        .await?;
    let raw = field(&token, "access_token")?;
    let live = a.introspect(raw, false).await?;
    let usual: Value = serde_json::from_slice(&live)?;
    assert_eq!(usual["active"], true);
    assert_eq!(usual["city"], "Delft");
    assert_eq!(usual["cnf"]["jkt"], "thumbprint");
    assert!(usual.get("vps").is_none());
    a.0.issued.invalidate_all();
    let cold = a.introspect(raw, false).await?;
    assert_eq!(cold, live);
    let extended: Value = serde_json::from_slice(&a.introspect(raw, true).await?)?;
    assert_eq!(extended["vps"], json!([]));
    assert!(extended.get("city").is_none());
    assert_eq!(a.introspect("other", false).await?, r#"{"active":false}"#);
    for name in [
        "active",
        "client_id",
        "cnf",
        "exp",
        "iss",
        "aud",
        "iat",
        "jti",
        "vps",
    ] {
        assert!(
            a.issue("i", "c", "s", evidence(json!({name:"evil"})), None)
                .await
                .is_err()
        );
    }
    Ok(())
}
#[tokio::test]
async fn strict_subject_check_precedes_client_cache() -> Result<()> {
    let (_dir, mut auth) = fixture().await?;
    let subject = "subject";
    let did = auth.subject(subject).await?;
    auth.0.vcr.vdr.add_method(subject).await?;
    let request = json!({"authorization_server":auth.issuer(subject),"scope":"service","token_type":"Bearer"});
    let cache_key = nuts_core::digest(serde_json::to_vec(&(subject, &did, &request))?);
    let response = json!({"access_token":nuts_core::random_token(),"token_type":"Bearer"});
    auth.0.received.insert(
        cache_key,
        Arc::new(access::Received::parse(&response, "service", None)?),
    );
    let cached = |auth: Auth| {
        let request = request.clone();
        async move {
            service::request(
                axum::extract::State(auth),
                axum::extract::Path(subject.into()),
                HeaderMap::new(),
                Bytes::from(request.to_string()),
            )
            .await
        }
    };
    Arc::get_mut(&mut auth.0).unwrap().strict = true;
    assert_eq!(cached(auth.clone()).await?.status(), StatusCode::OK);
    auth.0.vcr.vdr.deactivate(subject).await?;
    assert_eq!(
        cached(auth.clone()).await.unwrap_err().status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(auth.0.vcr.vdr.subject_did(subject).await?, did);
    Arc::get_mut(&mut auth.0).unwrap().strict = false;
    assert_eq!(cached(auth).await?.status(), StatusCode::OK);
    Ok(())
}
#[tokio::test]
async fn bound_metadata_origins() -> Result<()> {
    let (_dir, a) = fixture().await?;
    let issuer = a.issuer("subject");
    assert_eq!(
        a.well_known(&issuer, "oauth-authorization-server")?
            .as_str(),
        "https://example.org/.well-known/oauth-authorization-server/oauth2/subject"
    );
    for url in [
        "file:///tmp/foo",
        "http://169.254.169.254/latest",
        "https://user:pw@example.org",
        "https://example.org?issuer=other",
    ] {
        assert!(a.well_known(url, "oauth-authorization-server").is_err())
    }
    for endpoint in [
        "https://example.org:8080/token",
        "http://example.org/token",
        "https://example.org.evil.invalid/token",
        "https://evil.invalid/token",
    ] {
        assert!(a.endpoint(&issuer, endpoint).is_err());
    }
    assert!(a.endpoint(&issuer, &format!("{issuer}/token")).is_ok());
    Ok(())
}
#[test]
fn rejects_ambiguous_request_parameters() {
    assert!(form_data(b"client_id=a&client%5Fid=b").is_err());
    assert!(service::parse_vps("[]").is_err());
    assert!(service::parse_vps("[true]").is_err());
    assert!(!service::sender_matches(
        "did:web:example.org:iam:s",
        "https://example.org.evil.invalid/oauth2/s"
    ));
    assert!(service::sender_matches(
        "did:web:example.org:iam:s",
        "https://example.org/oauth2/s"
    ));
}
#[test]
fn validates_owner_mapping() {
    let pd = json!({"id":"test","input_descriptors":[]});
    for doc in [
        json!({"unknown":pd}),
        json!({}),
        json!({"organization":pd,"user":pd}),
        json!({"organization":{}}),
    ] {
        assert!(policy::Policy::parse(doc).is_err())
    }
    assert!(policy::Policy::parse(json!({"organization":pd})).is_ok())
}
