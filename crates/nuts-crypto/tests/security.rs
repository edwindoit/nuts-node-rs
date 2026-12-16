#![forbid(unsafe_code)]
//! Rejections use fresh signatures on each malformed payload. A failure at
//! serialization or an invalid test signature cannot mask a claim check.
use nuts_core::{b64, digest, now, random_token};
use nuts_crypto::{
    Algorithm, Compact, Dpop, Filesystem, KeyBackend, PrivateKey, ProofTarget, check_times,
};
use nuts_storage::Store;
use serde_json::{Value, json};

fn sign(key: &PrivateKey, header: &Value, body: &[u8]) -> String {
    let input = format!("{}.{}", b64(serde_json::to_vec(header).unwrap()), b64(body));
    format!("{}.{}", input, b64(key.sign(input.as_bytes()).unwrap()))
}

fn target<'a>(token: &'a str, thumb: &'a str, nonce: &'a str) -> ProofTarget<'a> {
    ProofTarget {
        method: "POST",
        url: "https://service.example/resource?a=1",
        nonce: Some(nonce),
        access_token: Some(token),
        thumbprint: Some(thumb),
    }
}

#[tokio::test]
async fn dpop_rejects_bad_claims_and_replays_but_does_not_burn_a_valid_attempt() {
    let store = Store::memory().await.unwrap();
    let key = PrivateKey::generate(Algorithm::P256).await.unwrap();
    let public = key.public();
    let thumb = public.thumbprint();
    let token = random_token();
    let nonce = random_token();
    let header = json!({"typ":"dpop+jwt","alg":"ES256","jwk":public.jwk()});
    let claims = json!({"jti":random_token(),"iat":now(),"htu":"https://service.example/resource",
        "htm":"POST","ath":digest(&token),"nonce":nonce});
    let request = || target(&token, &thumb, &nonce);
    for (name, value) in [
        ("iat", json!(now() - 90)),
        ("iat", json!(now() + 90)),
        ("iat", json!(i64::MAX)),
        ("iat", json!("1")),
        ("iat", json!(null)),
        ("jti", json!("")),
        ("jti", json!("a".repeat(257))),
        ("jti", json!(7)),
        ("htu", json!("http://service.example/resource")),
        ("htu", json!("https://service.example:444/resource")),
        ("htu", json!("https://a@service.example/resource")),
        ("htu", json!("https://service.example/other")),
        ("htm", json!("GET")),
        ("htm", json!("post")),
        ("nonce", json!("other")),
        ("ath", json!(digest("a"))),
        ("exp", json!(now() - 60)),
        ("nbf", json!(now() + 60)),
    ] {
        let mut bad = claims.clone();
        bad[name] = value;
        let signed = sign(&key, &header, &serde_json::to_vec(&bad).unwrap());
        assert_eq!(
            Compact::parse(&signed).unwrap().claims(&public).unwrap(),
            bad
        );
        assert!(
            Dpop::verify(&store, &signed, request(), 5).await.is_err(),
            "{name}"
        );
    }
    for name in ["iat", "jti", "htm", "htu", "ath", "nonce"] {
        let mut bad = claims.clone();
        bad.as_object_mut().unwrap().remove(name);
        let signed = sign(&key, &header, &serde_json::to_vec(&bad).unwrap());
        assert!(
            Dpop::verify(&store, &signed, request(), 5).await.is_err(),
            "{name}"
        );
    }
    let signed = sign(&key, &header, &serde_json::to_vec(&claims).unwrap());
    assert_eq!(
        Dpop::verify(&store, &signed, request(), 5).await.unwrap(),
        thumb
    );
    let mut again = claims;
    // Derive from the original proof. The clock may have advanced to
    // the next second during the preceding signature checks.
    again["iat"] = (again["iat"].as_i64().unwrap() - 1).into();
    let replay = sign(&key, &header, &serde_json::to_vec(&again).unwrap());
    assert!(signed != replay);
    assert!(Dpop::verify(&store, &replay, request(), 5).await.is_err());
}

#[tokio::test]
async fn contradictory_protected_headers_and_ambiguous_claims_are_rejected() {
    let key = PrivateKey::generate(Algorithm::P256).await.unwrap();
    let public = key.public();
    let other = PrivateKey::generate(Algorithm::P256)
        .await
        .unwrap()
        .public();
    let hdr = json!({"alg":"ES256","typ":"dpop+jwt","jwk":public.jwk()});
    for (k, v) in [
        ("d", json!("secret")),
        ("key_ops", json!(["sign"])),
        ("key_ops", json!("verify")),
        ("key_ops", json!(["verify", "verify"])),
        ("use", json!("enc")),
        ("alg", json!("ES384")),
    ] {
        let mut bad = hdr.clone();
        bad["jwk"][k] = v;
        assert!(Compact::parse(&sign(&key, &bad, b"{}")).is_err());
    }
    let wrong = sign(&key, &json!({"alg":"ES256","jwk":other.jwk()}), b"{}");
    let parsed = Compact::parse(&wrong).unwrap();
    assert!(parsed.claims(&public).is_err());
    assert!(parsed.claims(&other).is_err());
    for bad in [
        br#"{"aud":"good","aud":"other"}"#.as_slice(),
        br#"{"nested":{"a":1,"\u0061":2}}"#,
        b"[]",
    ] {
        let signed = sign(&key, &hdr, bad);
        assert!(Compact::parse(&signed).unwrap().claims(&public).is_err());
    }
    let unknown = sign(
        &key,
        &json!({"alg":"ES256","crit":["other"],"other":"test"}),
        b"{}",
    );
    assert!(Compact::parse(&unknown).is_err());
    for alg in ["HS256", "ES384", "EdDSA", "PS256"] {
        let signed = sign(&key, &json!({"alg":alg}), b"{}");
        assert!(Compact::parse(&signed).unwrap().claims(&public).is_err());
    }
    for bad in [
        json!({"exp":i64::MIN}),
        json!({"iat":i64::MAX}),
        json!({"nbf":now()+60}),
        json!({"iat":now(),"exp":now()}),
        json!({"exp":"0"}),
    ] {
        assert!(check_times(&bad, 2, false).is_err());
    }
}

#[tokio::test]
async fn invalid_dpop_headers_and_forged_signature_fail() {
    let db = Store::memory().await.unwrap();
    let key = PrivateKey::generate(Algorithm::Ed25519).await.unwrap();
    let other = PrivateKey::generate(Algorithm::Ed25519).await.unwrap();
    let header = json!({"typ":"dpop+jwt","alg":"EdDSA","jwk":key.public().jwk()});
    let body = serde_json::to_vec(
        &json!({"jti":random_token(),"iat":now(),"htu":"https://host.example/","htm":"GET"}),
    )
    .unwrap();
    let target = || ProofTarget::new("GET", "https://host.example/");
    for (name, v) in [
        ("typ", json!("JWT")),
        ("jwk", Value::Null),
        ("kid", json!("key")),
        ("x5c", json!(["a", "b"])),
        ("jku", json!("https://other.example/")),
    ] {
        let mut bad = header.clone();
        bad[name] = v;
        assert!(
            Dpop::verify(&db, &sign(&key, &bad, &body), target(), 0)
                .await
                .is_err()
        );
    }
    assert!(
        Dpop::verify(&db, &sign(&other, &header, &body), target(), 0)
            .await
            .is_err()
    );
    assert!(
        Dpop::verify(&db, &sign(&key, &header, &body), target(), 0)
            .await
            .is_ok()
    );
}

#[cfg(unix)]
#[tokio::test]
async fn files_must_be_private_regular_objects_and_never_follow_links() {
    use std::{
        fs,
        os::unix::fs::{PermissionsExt, symlink},
    };
    let dir = tempfile::tempdir().unwrap();
    let backend = Filesystem::new(dir.path().into()).await.unwrap();
    let key = PrivateKey::generate(Algorithm::Ed25519).await.unwrap();
    backend.save("issuer", &key).await.unwrap();
    let path = dir.path().join("issuer_private.pem");
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    symlink(&path, dir.path().join("link_private.pem")).unwrap();
    assert!(backend.load("link").await.is_err());
    fs::set_permissions(path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(backend.load("issuer").await.is_err());
}
