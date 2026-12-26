// SPDX-License-Identifier: Apache-2.0
//! Shared root helpers ported from `helpers.go`.
//!
//! These helpers mirror the TypeScript/Python coercion rules used by the
//! root modules: numeric values whose mathematical value is an integer count as
//! integers, collections compare by value, and public keys compare in constant
//! time. Core `canon` accessors are reused rather than duplicated.

use std::collections::BTreeSet;

use crate::core::bytes::constant_time_equal;
use crate::core::canon::{Object, PyFloat, Value};
use crate::production_common::HybridPublicKey;

/// Upper bound accepted for any configured timeout in seconds.
///
/// Keeps every `Duration::from_secs_f64` conversion and deadline addition
/// inside `std::time`'s infallible range; larger finite values are refused at
/// configuration time instead of panicking at startup.
pub(crate) const MAX_TIMEOUT_SECONDS: f64 = 31_536_000.0;

/// Converts a float to an integer when it is finite, integral and bounded
/// (`bpFloatToInt`).
#[must_use]
pub fn float_to_int(value: f64) -> Option<i64> {
    if !value.is_finite() || value.trunc() != value {
        return None;
    }
    if !(-9.0e18..=9.0e18).contains(&value) {
        return None;
    }
    Some(value as i64)
}

/// Mirrors the TypeScript/Python integer check: any numeric value whose
/// mathematical value is an integer (JS `Number.isInteger`) is accepted
/// (`bpIntFromAny`). Booleans are never integers.
#[must_use]
pub fn int_from_value(value: &Value) -> Option<i64> {
    match value {
        Value::Int(n) => Some(*n),
        Value::BigInt(n) => i64::try_from(n).ok(),
        Value::Float(PyFloat(f)) => float_to_int(*f),
        _ => None,
    }
}

/// Mirrors the Python `_is_int` check: only true integer JSON values are
/// accepted; booleans and floats (even integral floats) are refused.
#[must_use]
pub fn strict_int_from_value(value: &Value) -> Option<i64> {
    match value {
        Value::Int(n) => Some(*n),
        Value::BigInt(n) => i64::try_from(n).ok(),
        _ => None,
    }
}

/// Mirrors JS `typeof value === "number" && Number.isFinite(value)`
/// (`bpFiniteNumber`). Booleans are not numbers.
#[must_use]
pub fn finite_number(value: &Value) -> Option<f64> {
    let number = match value {
        Value::Int(n) => *n as f64,
        Value::BigInt(n) => n.to_string().parse::<f64>().ok()?,
        Value::Float(PyFloat(f)) => *f,
        _ => return None,
    };
    if number.is_nan() || number.is_infinite() {
        return None;
    }
    Some(number)
}

/// Compares two optional hybrid public keys in constant time (`bpSamePublic`).
#[must_use]
pub fn same_public(a: Option<&HybridPublicKey>, b: Option<&HybridPublicKey>) -> bool {
    let (Some(a), Some(b)) = (a, b) else {
        return false;
    };
    constant_time_equal(&a.classical, &b.classical) && constant_time_equal(&a.pqc, &b.pqc)
}

/// Returns the sorted keys of a JSON object (`bpSortedKeys`).
///
/// `canon::Object` is a `BTreeMap`, so this is already in code-point order.
#[must_use]
pub fn sorted_keys(map: &Object) -> Vec<String> {
    map.keys().cloned().collect()
}

/// Reports whether `list` contains `needle` (`bpContainsString`).
#[must_use]
pub fn contains_string(list: &[String], needle: &str) -> bool {
    list.iter().any(|item| item == needle)
}

/// Returns the unique members of `list` sorted by code point
/// (`bpUniqueSorted`).
#[must_use]
pub fn unique_sorted(list: &[String]) -> Vec<String> {
    let set: BTreeSet<String> = list.iter().cloned().collect();
    set.into_iter().collect()
}

/// Compares JSON-ish values with numeric coercion so int, big-int and float
/// representations of the same integer compare equal (`bpValuesEqual`).
#[must_use]
pub fn values_equal(a: &Value, b: &Value) -> bool {
    if let (Some(ai), Some(bi)) = (int_from_value(a), int_from_value(b)) {
        return ai == bi;
    }
    a == b
}
