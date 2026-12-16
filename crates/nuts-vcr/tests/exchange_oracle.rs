#![forbid(unsafe_code)]
//! Differential test. Only authenticated credentials enter either evaluator.
//! The Go executable is linked from the pinned checkout by scripts/tls.sh.
use nuts_core::{Config, Outbound, b64, now};
use nuts_crypto::{Algorithm, KeyStore, PrivateKey};
use nuts_pki::Pki;
use nuts_storage::Store;
use nuts_vcr::{Credential, Vcr, pe::Definition, raw_string};
use nuts_vdr::{Signer, Vdr};
use serde_json::{Value, json};
use std::{
    path::PathBuf,
    process::{Command, Stdio},
    sync::Arc,
};

async fn credentials() -> Vec<Credential> {
    let dir = tempfile::tempdir().unwrap();
    let (_, cfg) = Config::load(
        vec![
            "server".into(),
            "--strictmode=false".into(),
            "--url=https://issuer.example".into(),
            format!("--datadir={}", dir.path().display()),
        ],
        [],
    )
    .await
    .unwrap();
    let db = Store::memory().await.unwrap();
    let http = Outbound::new(&cfg).await.unwrap();
    let keys = KeyStore::open(&cfg, db.clone()).await.unwrap();
    let pki = Pki::from_config(&cfg).await.unwrap();
    let vdr = Vdr::new(&cfg, db.clone(), keys, pki, http.clone()).unwrap();
    let vcr = Vcr::new(&cfg, db, vdr, http).await.unwrap();
    let key = Arc::new(PrivateKey::generate(Algorithm::P384).await.unwrap());
    let did = format!("did:jwk:{}", b64(key.public().jwk().to_string()));
    let signer = Signer {
        kid: format!("{did}#0"),
        did,
        key,
    };
    let mut credentials = Vec::new();
    for (format, city) in [
        ("ldp_vc", "IJbergen"),
        ("jwt_vc", "IJbergen"),
        ("ldp_vc", "Delft"),
    ] {
        let template = json!({"format":format,"type":"NutsOrganizationCredential",
            "credentialSubject":{"id":"did:web:example.com","organization":{"city":city,"name":"care group"}}});
        let signed = vcr.sign_template(&signer, &template).await.unwrap();
        credentials.push(vcr.verify_credential(&signed.raw, now()).await.unwrap());
    }
    credentials
}

fn definitions() -> Vec<(String, Value)> {
    let root = PathBuf::from(std::env::var("REF").unwrap()).join("vcr/pe/test");
    let mut definitions = Vec::new();
    for name in ["pd_jsonld", "pd_jwt", "pd_jsonld_jwt", "pd_jsonld_jwt_pick"] {
        let bytes = std::fs::read(root.join(format!("{name}.json"))).unwrap();
        definitions.push((name.to_owned(), serde_json::from_slice(&bytes).unwrap()));
    }
    for (name, fields) in [
        (
            "object",
            json!([{"id":"value","path":["$.credentialSubject.organization.name"]}]),
        ),
        (
            "array",
            json!([{"id":"value","path":["$.credentialSubject[0].organization.name"]}]),
        ),
        (
            "type",
            json!([{"id":"value","path":["$.type"],"filter":{"type":"string","const":"NutsOrganizationCredential"}}]),
        ),
        (
            "optional",
            json!([{"id":"value","path":["$.nonexistent"],"optional":true}]),
        ),
        (
            "enum",
            json!([{"id":"value","path":["$.credentialSubject.organization.city","$.credentialSubject[0].organization.city"],
               "filter":{"type":"string","enum":["IJbergen","Utrecht"]}}]),
        ),
        (
            "capture",
            json!([{"id":"value","path":["$.credentialSubject.organization.name","$.credentialSubject[0].organization.name"],
               "filter":{"type":"string","pattern":"^care (.*)$"}}]),
        ),
        (
            "unmatched-optional",
            json!([{"id":"value","path":["$.credentialSubject.organization.name","$.credentialSubject[0].organization.name"],
               "filter":{"type":"string","pattern":"^company"},"optional":true}]),
        ),
    ] {
        definitions.push((
            name.to_owned(),
            json!({"id":"test","input_descriptors":[{"id":"d","constraints":{"fields":fields}}]}),
        ));
    }
    let descriptor = |id: &str, city: &str, group: &str| {
        json!({
        "id":id,"group":[group],"constraints":{"fields":[{"id":id,"path":["$.credentialSubject.organization.city","$.credentialSubject[0].organization.city"],
        "filter":{"type":"string","const":city}}]}})
    };
    let a = descriptor("a", "IJbergen", "a");
    let b = descriptor("b", "Delft", "b");
    let both = descriptor("also", "IJbergen", "b");
    for (name, descriptors, requirements) in [
        (
            "ordered",
            json!([a, b]),
            json!([{"rule":"all","from":"a"},{"rule":"all","from":"b"}]),
        ),
        (
            "reversed",
            json!([a, b]),
            json!([{"rule":"all","from":"b"},{"rule":"all","from":"a"}]),
        ),
        (
            "nested",
            json!([a, b]),
            json!([{"rule":"pick","count":1,"from_nested":[{"rule":"all","from":"b"},{"rule":"all","from":"a"}]}]),
        ),
        (
            "nested-all",
            json!([a, b]),
            json!([{"rule":"all","from_nested":[{"rule":"all","from":"b"},{"rule":"all","from":"a"}]}]),
        ),
        (
            "pick-max",
            json!([a, b]),
            json!([{"rule":"pick","max":1,"from_nested":[{"rule":"all","from":"b"},{"rule":"all","from":"a"}]}]),
        ),
        (
            "pick-min",
            json!([a, b]),
            json!([{"rule":"pick","min":1,"from_nested":[{"rule":"all","from":"b"},{"rule":"all","from":"a"}]}]),
        ),
        (
            "overlap",
            json!([a, both]),
            json!([{"rule":"all","from":"a"},{"rule":"all","from":"b"}]),
        ),
        ("basic-overlap", json!([a, both]), json!([])),
        ("basic", json!([a, b]), json!([])),
    ] {
        let mut doc = json!({"id":"group","input_descriptors":descriptors});
        if !requirements.as_array().unwrap().is_empty() {
            doc["submission_requirements"] = requirements;
        }
        definitions.push((name.to_owned(), doc));
    }
    definitions
}

fn oracle(examples: Vec<Value>) -> Vec<Value> {
    let exe = PathBuf::from(std::env::var("NUTS_TOOLS").unwrap()).join("pex");
    let mut go = Command::new(exe)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    serde_json::to_writer(go.stdin.take().unwrap(), &examples).unwrap();
    let output = go.wait_with_output().unwrap();
    assert!(output.status.success());
    serde_json::from_slice(&output.stdout).unwrap()
}

#[tokio::test]
#[ignore = "requires REF and the pinned Go Presentation Exchange driver"]
async fn compare_selection_submission_and_mapped_claims() {
    let credentials = credentials().await;
    let mut expected = Vec::new();
    let mut inputs = Vec::new();
    for (name, doc) in definitions() {
        let def = Definition::parse(&doc).unwrap();
        for row in [
            vec![],
            vec![0],
            vec![1],
            vec![2],
            vec![0, 1],
            vec![1, 0],
            vec![2, 1, 0],
        ] {
            let wallet: Vec<_> = row
                .iter()
                .map(|&i: &usize| credentials[i].clone())
                .collect();
            let raw: Vec<_> = wallet.iter().map(|v| raw_string(&v.raw).unwrap()).collect();
            inputs.push(json!({"definition":doc,"credentials":raw}));
            let result=def.select(&wallet).ok().map_or(Value::Null, |selection|{
                let submission=def.submission(&wallet,&selection).unwrap();
                json!({"mappings":submission.get("descriptor_map").cloned().unwrap_or(json!([])),"fields":selection.fields})
            });
            assert_eq!(def.matches(&wallet), !result.is_null());
            expected.push((format!("{name} {row:?}"), result));
        }
    }
    let go = oracle(inputs);
    assert_eq!(go.len(), expected.len());
    let mut failed = 0;
    for ((name, actual), reference) in expected.iter().zip(go) {
        if actual != &reference {
            eprintln!("{name} Go={reference} Rust={actual}");
            failed += 1;
        }
    }
    assert_eq!(failed, 0);
    println!(
        "PASS  {} pinned PEX mappings and field projections",
        expected.len()
    );
}
