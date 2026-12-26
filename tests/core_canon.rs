// SPDX-License-Identifier: Apache-2.0
mod common;

use algovoi_bubble_production::core::canon::{
    canonical_bytes, dumps, loads, roundtrips, CanonError, Object, PyFloat, Value,
};

fn object(pairs: &[(&str, Value)]) -> Value {
    let mut map = Object::new();
    for (key, value) in pairs {
        map.insert((*key).to_owned(), value.clone());
    }
    Value::Object(map)
}

#[test]
fn canon_matches_python_fixture() {
    let fx = common::fixture();
    let samples = common::as_list(fx.get("canon").expect("canon fixture"));
    assert_eq!(samples.len(), 5);
    for raw in samples {
        let sample = common::as_map(raw);
        let input = sample.get("input").expect("input");
        let expected = common::as_str(sample.get("dumps").expect("dumps"));
        let got = dumps(input).expect("dumps");
        assert_eq!(got, expected, "input {input:?}");
        assert_eq!(
            canonical_bytes(input).expect("canonical bytes"),
            expected.as_bytes()
        );
    }
}

#[test]
fn canon_floats_and_strictness_match_reference() {
    let cases: Vec<(Value, &str)> = vec![
        (Value::Float(PyFloat(1.5)), "1.5"),
        (Value::Float(PyFloat(1e-4)), "0.0001"),
        (Value::Float(PyFloat(1e-5)), "1e-05"),
        (Value::Float(PyFloat(1e-7)), "1e-07"),
        (Value::Float(PyFloat(0.1)), "0.1"),
        (Value::Float(PyFloat(-0.0)), "-0.0"),
        (Value::Float(PyFloat(123.456)), "123.456"),
        (Value::Float(PyFloat(1.0)), "1.0"),
        (Value::Float(PyFloat(1e16)), "1e+16"),
        (Value::Int(1), "1"),
        (Value::Int(1_000_000_000_000_000), "1000000000000000"),
    ];
    for (value, want) in cases {
        let got = dumps(&value).expect("dumps");
        assert_eq!(got, want, "value {value:?}");
    }

    let nan = dumps(&Value::Float(PyFloat(f64::NAN))).unwrap_err();
    assert_eq!(
        nan.message,
        "Out of range float values are not JSON compliant"
    );
    let inf = dumps(&Value::Float(PyFloat(f64::INFINITY))).unwrap_err();
    assert_eq!(
        inf.message,
        "Out of range float values are not JSON compliant"
    );
    let ninf = dumps(&Value::Float(PyFloat(f64::NEG_INFINITY))).unwrap_err();
    assert_eq!(
        ninf.message,
        "Out of range float values are not JSON compliant"
    );

    let keyed = object(&[
        ("\u{00e9}", Value::Int(1)),
        ("e", Value::Int(2)),
        ("\u{1f600}", Value::Int(3)),
        ("\u{e000}", Value::Int(4)),
    ]);
    let got = dumps(&keyed).expect("dumps");
    assert_eq!(
        got,
        "{\"e\": 2, \"\\u00e9\": 1, \"\\ue000\": 4, \"\\ud83d\\ude00\": 3}"
    );
}

#[test]
fn canon_lone_surrogates_are_refused_on_load_and_encoded_on_dump() {
    for bad in [
        "{\"a\": \"\\ud800\"}",
        "{\"a\": \"\\udc00\"}",
        "{\"a\": \"\\ud800x\"}",
        "{\"\\ud800\": 1}",
        "{\"a\": \"\\ud800\\ud800\"}",
    ] {
        let err = loads(bad).unwrap_err();
        assert_eq!(
            err.message, "invalid string encoding: lone surrogate",
            "input {bad}"
        );
    }
    // A valid surrogate pair is decoded to one scalar and re-escaped by dumps.
    let parsed = loads("{\"a\": \"\\ud83d\\ude00\"}").expect("valid pair");
    assert_eq!(parsed["a"], Value::Str("\u{1f600}".to_owned()));
    assert_eq!(
        dumps(&Value::Object(parsed)).expect("dumps"),
        "{\"a\": \"\\ud83d\\ude00\"}"
    );
    assert_eq!(
        dumps(&Value::Str("\u{1f600}".to_owned())).expect("dumps"),
        "\"\\ud83d\\ude00\""
    );
}

#[test]
fn canon_loads_strict_and_roundtrips_match_reference() {
    let err = loads("{\"a\":1,\"a\":2}").unwrap_err();
    assert!(err.message.contains("duplicate key: a"), "error = {err}");
    assert!(loads("[1,2]").is_err());
    let err = loads("{\"a\": NaN}").unwrap_err();
    assert!(
        err.message.contains("invalid constant: NaN"),
        "error = {err}"
    );
    let err = loads("{\"a\": Infinity}").unwrap_err();
    assert!(
        err.message.contains("invalid constant: Infinity"),
        "error = {err}"
    );
    let err = loads("{\"a\": -Infinity}").unwrap_err();
    assert!(
        err.message.contains("invalid constant: -Infinity"),
        "error = {err}"
    );
    for bad in ["\"text\"", "42", "null"] {
        assert!(loads(bad).is_err(), "accepted top-level {bad}");
    }

    let ok = loads("{\"a\": [1, 2], \"b\": \"x\"}").expect("loads");
    let got = dumps(&Value::Object(ok)).expect("dumps");
    assert_eq!(got, "{\"a\": [1, 2], \"b\": \"x\"}");
    assert!(roundtrips("{\"a\": [1, 2], \"b\": \"x\"}"));
    assert!(!roundtrips("{\"b\": \"x\", \"a\": [1, 2]}"));
    assert!(roundtrips("{\"x\": 1.0}"));
    assert!(!roundtrips("{\"x\": 1e16}"));
    let exp = loads("{\"x\": 1e16}").expect("loads");
    assert_eq!(dumps(&Value::Object(exp)).expect("dumps"), "{\"x\": 1e+16}");
    let zero = loads("{\"a\": -0, \"b\": -0.0}").expect("loads");
    assert_eq!(
        dumps(&Value::Object(zero)).expect("dumps"),
        "{\"a\": 0, \"b\": -0.0}"
    );

    let parsed = loads("{\"x\": 1.0, \"y\": 1}").expect("loads");
    assert_eq!(parsed.get("x"), Some(&Value::Float(PyFloat(1.0))));
    assert_eq!(parsed.get("y"), Some(&Value::Int(1)));
    assert_eq!(
        dumps(&Value::Object(parsed)).expect("dumps"),
        "{\"x\": 1.0, \"y\": 1}"
    );

    for bad in ["{\"a\": 1e999}", "{\"a\": -1e999}"] {
        assert!(loads(bad).is_err(), "accepted overflow {bad}");
    }
}

#[test]
fn canon_proto_keys_follow_python_dict_semantics() {
    let proto = loads("{\"__proto__\": {\"polluted\": true}, \"b\": 2}").expect("loads");
    assert_eq!(
        dumps(&Value::Object(proto)).expect("dumps"),
        "{\"__proto__\": {\"polluted\": true}, \"b\": 2}"
    );
    let err = loads("{\"__proto__\": 1, \"__proto__\": 2}").unwrap_err();
    assert!(err.message.contains("duplicate key: __proto__"));
}

#[test]
fn canon_python_reference_behaviours() {
    assert_eq!(
        dumps(&object(&[("b", Value::Int(1)), ("a", Value::Int(2))])).unwrap(),
        dumps(&object(&[("a", Value::Int(2)), ("b", Value::Int(1))])).unwrap()
    );
    let nested = object(&[
        (
            "z",
            object(&[
                ("y", Value::Int(1)),
                (
                    "x",
                    Value::Array(vec![object(&[("b", Value::Int(1)), ("a", Value::Int(2))])]),
                ),
            ]),
        ),
        ("a", Value::Bool(true)),
    ]);
    assert_eq!(
        dumps(&nested).unwrap(),
        "{\"a\": true, \"z\": {\"x\": [{\"a\": 2, \"b\": 1}], \"y\": 1}}"
    );

    let block = object(&[
        (
            "artifact_path",
            Value::Str("secure-transaction-plan.md".to_owned()),
        ),
        ("gate_rc", Value::Int(0)),
        ("index", Value::Int(0)),
        ("model_id", Value::Str("fixture".to_owned())),
        ("residual_risk", Value::Float(PyFloat(0.01))),
        ("stage", Value::Str("plan".to_owned())),
    ]);
    let text = dumps(&block).unwrap();
    assert!(text.contains("\"residual_risk\": 0.01"));
    assert!(roundtrips(&text));
    assert_eq!(loads(&text).unwrap(), *block.as_object().unwrap());

    // Escaped and literal spellings parse equal, but only canonical escaping round-trips.
    let escaped = "{\"a\": \"caf\\u00e9\"}";
    let literal = "{\"a\": \"caf\u{00e9}\"}";
    assert_eq!(loads(escaped).unwrap(), loads(literal).unwrap());
    assert!(roundtrips(escaped));
    assert!(!roundtrips(literal));

    assert!(!roundtrips(" {\"a\": 1}"));
    assert!(!roundtrips("{\"a\": 1}\n"));
    assert!(roundtrips("{\"a\": 1}"));
    for variant in [
        "{\"b\": 2, \"a\": 1}",
        "{\"a\":1,\"b\":2}",
        "{\"a\": 1,\"b\": 2}",
        "{\"a\": 1, \"b\": 2 }",
    ] {
        assert!(!roundtrips(variant), "variant accepted: {variant}");
    }

    let legacy = object(&[
        ("stage", Value::Str("plan".to_owned())),
        ("gate_rc", Value::Int(0)),
        ("residual_risk", Value::Float(PyFloat(0.01))),
        (
            "nest",
            object(&[
                ("b", Value::Int(1)),
                ("a", Value::Array(vec![Value::Int(2)])),
            ]),
        ),
    ]);
    let legacy_text = dumps(&legacy).unwrap();
    assert_eq!(
        legacy_text,
        "{\"gate_rc\": 0, \"nest\": {\"a\": [2], \"b\": 1}, \"residual_risk\": 0.01, \"stage\": \"plan\"}"
    );
    assert!(roundtrips(&legacy_text));

    let err = canonical_bytes(&Value::Float(PyFloat(f64::NAN))).unwrap_err();
    assert!(matches!(err, CanonError { .. }));
}

#[test]
fn canon_big_integers_and_deep_nesting() {
    let big = loads("{\"n\": 123456789012345678901234567890}").expect("big int");
    assert!(matches!(big.get("n"), Some(Value::BigInt(_))));
    let got = dumps(&Value::Object(big)).expect("dumps");
    assert_eq!(got, "{\"n\": 123456789012345678901234567890}");
    let neg = loads("{\"n\": -123456789012345678901234567890}").expect("negative big int");
    assert_eq!(
        dumps(&Value::Object(neg)).expect("dumps"),
        "{\"n\": -123456789012345678901234567890}"
    );

    let deep = format!("{}{}{}", "{\"a\":".repeat(2001), "0", "}".repeat(2001));
    let err = loads(&deep).unwrap_err();
    assert_eq!(err.message, "JSON nesting too deep");
    assert!(!roundtrips(&deep));

    // Building and then dropping an owned 2001-level Value recurses in `Drop`;
    // run that case on a larger stack while still exercising the library's
    // iterative serializer against the reference depth ceiling.
    std::thread::Builder::new()
        .stack_size(16 * 1024 * 1024)
        .spawn(|| {
            let mut nested = Value::Int(0);
            for _ in 0..2001 {
                let mut map = Object::new();
                map.insert("a".to_owned(), nested);
                nested = Value::Object(map);
            }
            let err = dumps(&nested).unwrap_err();
            assert_eq!(err.message, "JSON nesting too deep");
        })
        .expect("spawn deep-dump test")
        .join()
        .expect("deep-dump test thread");
}
