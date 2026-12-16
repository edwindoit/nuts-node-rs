#![forbid(unsafe_code)]
use nuts_vcr::pe::{Definition, Path};
use serde_json::{Value, json};

fn definition(fields: Vec<Value>) -> Value {
    json!({"id":"policy","input_descriptors":[{"id":"one","group":["a"],"constraints":{"fields":fields}}]})
}

#[test]
fn rejects_ambiguous_mappings_and_malformed_requirements() {
    let mut doc = definition(vec![
        json!({"id":"name","path":["$.credentialSubject.name"]}),
    ]);
    assert!(Definition::parse(&doc).unwrap().required());
    for req in [
        json!({"rule":"pick","count":0,"from":"a"}),
        json!({"rule":"pick","from":"a","min":1,"max":0}),
        json!({"rule":"pick","from":"a","count":2}),
        json!({"rule":"pick","from":"a","min":0,"count":1}),
        json!({"rule":"pick","from":"a","count":1.5}),
        json!({"rule":"pick","from":"a","min":-1}),
        json!({"rule":"pick","from":"a","unknown":true}),
        json!({"rule":"all","from":"other"}),
        json!({"rule":"all","from_nested":[]}),
        json!({"rule":"all","from":"a","from_nested":[{"rule":"all","from":"a"}]}),
    ] {
        doc["submission_requirements"] = json!([req]);
        assert!(Definition::parse(&doc).is_err());
    }
    let mut nested = json!({"rule":"pick","from":"a","min":1});
    for _ in 0..9 {
        nested = json!({"rule":"all","from_nested":[nested]});
    }
    doc["submission_requirements"] = json!([nested]);
    assert!(Definition::parse(&doc).is_err());
    doc["submission_requirements"] = json!([]);
    let first = doc["input_descriptors"][0].clone();
    doc["input_descriptors"] = json!([first, first]);
    assert!(Definition::parse(&doc).is_err());
    doc["input_descriptors"][1]["id"] = "other".into();
    assert!(Definition::parse(&doc).is_err());
    let mut doc = definition(vec![]);
    doc["format"] = json!({"jwt_vc":{"alg":["ES256"]},"jwt_vc_json":{"alg":["PS256"]}});
    assert!(Definition::parse(&doc).is_err());
}

#[test]
fn rejects_expressions_excessive_patterns_and_unknown_constraints() {
    for path in [
        "$.",
        "$..name",
        "$[?(@.name)]",
        "$[-1]",
        "$[1:9]",
        "$[18446744073709551616]",
        "$()",
        "name",
    ] {
        assert!(Path::parse(path).is_err(), "{path}");
    }
    assert!(Path::parse(&("$".to_owned() + &".name".repeat(33))).is_err());
    let f = json!({"path":["$.type"],"filter":{"type":"string","pattern":"^a$"}});
    assert!(Definition::parse(&definition(vec![f.clone(); 32])).is_ok());
    assert!(Definition::parse(&definition(vec![f; 33])).is_err());
    let fields = vec![json!({"path":["$.type"]}); 64];
    let mut doc = definition(fields.clone());
    doc["input_descriptors"] = Value::Array(
        (0..5)
            .map(|id| json!({"id":id.to_string(),"constraints":{"fields":fields}}))
            .collect(),
    );
    assert!(Definition::parse(&doc).is_err());
    let mut doc = definition(vec![]);
    for invalid in [
        json!({"statuses":{"active":{"directive":"unknown"}}}),
        json!({"subject_is_issuer":"maybe"}),
        json!({"is_holder":[{"directive":"required","field_id":["missing"]}]}),
        json!({"limit_disclosure":"required"}),
        json!({"fields":[{"path":["$.name"],"predicate":"required"}]}),
    ] {
        doc["input_descriptors"][0]["constraints"] = invalid;
        assert!(Definition::parse(&doc).is_err());
    }
}
