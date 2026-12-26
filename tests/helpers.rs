// SPDX-License-Identifier: Apache-2.0
mod common;

use algovoi_bubble_production::core::canon::{Object, Value};
use algovoi_bubble_production::helpers::{
    contains_string, finite_number, float_to_int, int_from_value, same_public, sorted_keys,
    strict_int_from_value, unique_sorted, values_equal,
};
use algovoi_bubble_production::production_common::HybridKeyPair;

#[test]
fn helpers_int_coercion() {
    assert_eq!(int_from_value(&Value::Int(7)), Some(7));
    assert_eq!(int_from_value(&Value::Float(7.0.into())), Some(7));
    assert_eq!(int_from_value(&Value::Float((-7.0).into())), Some(-7));
    assert_eq!(int_from_value(&Value::Float(7.5.into())), None);
    assert_eq!(int_from_value(&Value::Float(f64::NAN.into())), None);
    assert_eq!(int_from_value(&Value::Bool(true)), None);
    assert_eq!(int_from_value(&Value::Null), None);

    assert_eq!(strict_int_from_value(&Value::Int(7)), Some(7));
    assert_eq!(strict_int_from_value(&Value::Float(7.0.into())), None);
    assert_eq!(strict_int_from_value(&Value::Str("7".to_owned())), None);
}

#[test]
fn helpers_float_to_int_bounds() {
    assert_eq!(float_to_int(3.0), Some(3));
    assert_eq!(float_to_int(-3.0), Some(-3));
    assert_eq!(float_to_int(3.5), None);
    assert_eq!(float_to_int(f64::NAN), None);
    assert_eq!(float_to_int(f64::INFINITY), None);
    assert_eq!(float_to_int(9.0e18), Some(9_000_000_000_000_000_000));
    assert_eq!(float_to_int(-9.0e18), Some(-9_000_000_000_000_000_000));
    assert_eq!(float_to_int(9.1e18), None);
    assert_eq!(float_to_int(-9.1e18), None);
}

#[test]
fn helpers_finite_number() {
    assert_eq!(finite_number(&Value::Int(5)), Some(5.0));
    assert_eq!(finite_number(&Value::Float(1.5.into())), Some(1.5));
    assert_eq!(finite_number(&Value::Float(f64::NAN.into())), None);
    assert_eq!(finite_number(&Value::Float(f64::INFINITY.into())), None);
    assert_eq!(finite_number(&Value::Bool(true)), None);
    assert_eq!(finite_number(&Value::Str("1.5".to_owned())), None);
}

#[test]
fn helpers_collections() {
    let first = HybridKeyPair::generate().expect("generate");
    let second = HybridKeyPair::generate().expect("generate");
    assert!(same_public(Some(first.public()), Some(first.public())));
    assert!(!same_public(Some(first.public()), Some(second.public())));
    assert!(!same_public(None, Some(first.public())));
    assert!(!same_public(None, None));

    let mut map = Object::new();
    map.insert("b".to_owned(), Value::Int(2));
    map.insert("a".to_owned(), Value::Int(1));
    let keys = sorted_keys(&map);
    assert_eq!(keys, vec!["a", "b"]);
    assert!(contains_string(&keys, "a"));
    assert!(!contains_string(&keys, "c"));

    assert_eq!(
        unique_sorted(&["b".to_owned(), "a".to_owned(), "b".to_owned()]),
        vec!["a", "b"]
    );
}

#[test]
fn helpers_values_equal() {
    assert!(values_equal(&Value::Int(1), &Value::Int(1)));
    assert!(values_equal(&Value::Int(1), &Value::Float(1.0.into())));
    assert!(values_equal(
        &Value::Float(1.5.into()),
        &Value::Float(1.5.into())
    ));
    assert!(!values_equal(
        &Value::Float(f64::NAN.into()),
        &Value::Float(f64::NAN.into())
    ));
    assert!(!values_equal(&Value::Int(1), &Value::Float(1.5.into())));
    assert!(!values_equal(&Value::Bool(true), &Value::Int(1)));
    assert!(!values_equal(&Value::Bool(false), &Value::Int(0)));
    assert!(values_equal(
        &Value::Str("x".to_owned()),
        &Value::Str("x".to_owned())
    ));
    assert!(values_equal(&Value::Bool(true), &Value::Bool(true)));

    // Python float -0.0 == 0.
    assert!(values_equal(
        &Value::Float((-0.0f64).into()),
        &Value::Int(0)
    ));
}
