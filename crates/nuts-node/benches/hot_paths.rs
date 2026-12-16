#![forbid(unsafe_code)]
//! All credentials and access tokens are signed and issued during setup.
//! Timed loops use the production verification, matching and lookup functions.
// Use the server's allocator selection in this separate executable.
#[path = "../src/allocator.rs"]
mod allocator;

use axum::{
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use criterion::{Criterion, criterion_group, criterion_main};
use nuts_auth::Auth;
use nuts_core::{Config, Outbound, field, now, random_token, timestamp};
use nuts_crypto::{Algorithm, Compact, KeyStore, PrivateKey};
use nuts_pki::Pki;
use nuts_storage::Store;
use nuts_vcr::{Credential, Vcr, pe::Definition};
use nuts_vdr::Vdr;
use serde_json::{Value, json};
use std::{hint::black_box, time::Duration};
use tokio::runtime::Runtime;
use tower::ServiceExt;
use url::form_urlencoded;

fn runtime() -> Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

fn jws(c: &mut Criterion) {
    let rt = runtime();
    let mut group = c.benchmark_group("JWS");
    let payload = json!({"iss":"did:web:issuer.example:iam:clinic","sub":"did:web:holder.example:iam:patient",
        "iat":now(),"nbf":now(),"exp":now()+900,"aud":"https://service.example/oauth2/app",
        "jti":random_token(),"scope":"test"});
    for alg in [
        Algorithm::Ed25519,
        Algorithm::P256,
        Algorithm::P384,
        Algorithm::Rsa,
    ] {
        let private = rt.block_on(PrivateKey::generate(alg)).unwrap();
        let public = private.public();
        let token = private
            .jwt("did:web:issuer.example:iam:clinic#sign", &payload)
            .unwrap();
        let parsed = Compact::parse(&token).unwrap();
        assert_eq!(parsed.claims(&public).unwrap(), payload);
        group.bench_function(alg.name(), |bencher| {
            bencher.iter(|| {
                Compact::parse(black_box(&token))
                    .unwrap()
                    .claims(black_box(&public))
                    .unwrap()
            })
        });
    }
    group.finish()
}

struct Fixture {
    _directory: tempfile::TempDir,
    auth: Auth,
    policy: Definition,
    credentials: Vec<Credential>,
    #[cfg(feature = "simd-json")]
    linked_data: Value,
    token: String,
}

async fn setup() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let policy = json!({"id":"organization",
        "format":{"jwt_vp":{"alg":["ES256"]},"jwt_vc":{"alg":["ES256"]}},
        "input_descriptors":[{"id":"clinic","constraints":{"fields":[
            {"path":["$.type"],"filter":{"type":"string","const":"NutsOrganizationCredential"}},
            {"id":"city","path":["$.credentialSubject[0].organization.city"],"filter":{"type":"string","const":"Delft"}},
            {"id":"name","path":["$.credentialSubject[0].organization.name"],"filter":{"type":"string","pattern":"^Clinic [A-Z]$"}}]}}]});
    let config_file = dir.path().join("policy.json");
    tokio::fs::write(
        &config_file,
        json!({"bench":{"organization":policy}}).to_string(),
    )
    .await
    .unwrap();
    let (_, cfg) = Config::load(
        vec![
            "server".into(),
            "--strictmode=false".into(),
            "--url=https://bench.example".into(),
            format!("--datadir={}", dir.path().display()),
            format!("--policy.directory={}", dir.path().display()),
        ],
        [],
    )
    .await
    .unwrap();
    let db = Store::memory().await.unwrap();
    let http = Outbound::new(&cfg).await.unwrap();
    let keys = KeyStore::open(&cfg, db.clone()).await.unwrap();
    let pki = Pki::from_config(&cfg).await.unwrap();
    let vdr = Vdr::new(&cfg, db.clone(), keys.clone(), pki, http.clone()).unwrap();
    let (_, doc) = vdr.create(Some("app")).await.unwrap();
    let did = field(&doc, "id").unwrap();
    let vcr = Vcr::new(&cfg, db.clone(), vdr, http.clone()).await.unwrap();
    let mut credentials = Vec::new();
    for city in ["Rotterdam", "Delft"] {
        let vc=vcr.issue(&json!({"type":"NutsOrganizationCredential","format":"jwt_vc",
            "issuer":did,"credentialSubject":{"id":did,"organization":{"city":city,"name":"Clinic A"}},
            "withStatusList2021Revocation":false})).await.unwrap();
        credentials.push(vcr.verify_credential(&vc.raw, now()).await.unwrap());
    }
    let policy = Definition::parse(&policy).unwrap();
    let selection = policy.select(&credentials).unwrap();
    assert_eq!(selection.indices, vec![1]);
    let submission = policy.submission(&credentials, &selection).unwrap();
    let endpoint = "https://bench.example/oauth2/app";
    let vp=vcr.present(did,&selection.credentials(&credentials).unwrap(),
        &json!({"format":"jwt_vp","includeHolder":true,"domain":endpoint,"expires":timestamp(now()+5).unwrap(),"nonce":random_token()})).await.unwrap();
    #[cfg(feature = "simd-json")]
    let linked_data = vcr.issue(&json!({"type":"NutsOrganizationCredential","format":"ldp_vc",
        "issuer":did,"credentialSubject":{"id":did,"organization":{"city":"Delft","name":"Clinic A"}},
        "withStatusList2021Revocation":false})).await.unwrap().raw;
    let auth = Auth::new(&cfg, db, vcr, keys, http).await.unwrap();
    let form = form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "vp_token-bearer")
        .append_pair("client_id", endpoint)
        .append_pair("scope", "bench")
        .append_pair("assertion", vp.as_str().unwrap())
        .append_pair("presentation_submission", &submission.to_string())
        .finish();
    let request = Request::post("/oauth2/app/token")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(form))
        .unwrap();
    let result = auth.public().oneshot(request).await.unwrap();
    let status = result.status();
    let data: Value =
        serde_json::from_slice(&to_bytes(result.into_body(), 65536).await.unwrap()).unwrap();
    assert_eq!(status, StatusCode::OK, "{}", data["error_description"]);
    let token = field(&data, "access_token").unwrap().to_owned();
    let active: Value =
        serde_json::from_slice(&auth.introspect(&token, false).await.unwrap()).unwrap();
    assert_eq!(active["active"], true);
    assert_eq!(active["city"], "Delft");
    Fixture {
        _directory: dir,
        auth,
        policy,
        credentials,
        #[cfg(feature = "simd-json")]
        linked_data,
        token,
    }
}

fn authorization(c: &mut Criterion) {
    let rt = runtime();
    let f = rt.block_on(setup());
    let mut group = c.benchmark_group("PEX");
    assert!(!f.policy.matches(&f.credentials[..1]));
    group.bench_function("match", |b| {
        b.iter(|| f.policy.matches(black_box(&f.credentials)))
    });
    group.bench_function("miss", |b| {
        b.iter(|| f.policy.matches(black_box(&f.credentials[..1])))
    });
    group.bench_function("select", |b| {
        b.iter(|| f.policy.select(black_box(&f.credentials)).unwrap())
    });
    group.finish();
    let mut group = c.benchmark_group("RFC7662");
    for (name, extended) in [("standard", false), ("extended", true)] {
        group.bench_function(name, |b| {
            b.to_async(&rt).iter(|| async {
                f.auth
                    .introspect(black_box(&f.token), extended)
                    .await
                    .unwrap()
            })
        });
    }
    let missing = random_token();
    group.bench_function("unknown_sqlite", |b| {
        b.to_async(&rt)
            .iter(|| async { f.auth.introspect(black_box(&missing), false).await.unwrap() })
    });
    group.finish();

    // Isolate the encoder on the actual signed presentation and its
    // introspection record. Both measurements use the same release build.
    #[cfg(feature = "simd-json")]
    {
        let body = rt.block_on(f.auth.introspect(&f.token, true)).unwrap();
        let extended = nuts_core::strict_json(&body).unwrap();
        let jwt = extended["vps"][0].as_str().unwrap();
        let payload = nuts_core::unb64(jwt.split('.').nth(1).unwrap()).unwrap();
        let claims = nuts_core::strict_json(&payload).unwrap();
        let mut group = c.benchmark_group("JSON");
        for (case, input) in [
            ("vp", claims),
            ("extended", extended),
            ("ldp", f.linked_data),
        ] {
            assert_eq!(nuts_core::wire_json(&input).unwrap(), input.to_string());
            group.bench_function(format!("serde_{case}"), |b| {
                b.iter(|| serde_json::to_string(black_box(&input)).unwrap())
            });
            group.bench_function(format!("simd_{case}"), |b| {
                b.iter(|| nuts_core::wire_json(black_box(&input)).unwrap())
            });
        }
        group.finish();
    }
}
criterion_group! {
    name=benches;
    config=Criterion::default().sample_size(80).warm_up_time(Duration::from_secs(2)).measurement_time(Duration::from_secs(5));
    targets=jws,authorization
}
criterion_main!(benches);
