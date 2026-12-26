// SPDX-License-Identifier: Apache-2.0
//! Canonical JSON ported from `core/canon.go` and the Python `sats_canon.py`
//! reference.
//!
//! Output matches Python
//! `json.dumps(obj, sort_keys=True, ensure_ascii=True, allow_nan=False)` byte
//! for byte: default `", "` and `": "` separators, Python float repr,
//! lower-case `\uXXXX` escapes, and keys sorted by Unicode code point.

use std::collections::BTreeMap;
use std::fmt;

use num_bigint::BigInt;
use thiserror::Error;

/// Maximum canonical JSON nesting depth.
pub const MAX_CANON_DEPTH: usize = 2000;

/// Canonical JSON object representation.
pub type Object = BTreeMap<String, Value>;

/// Reports a canonicalisation or strict-parse refusal.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{message}")]
pub struct CanonError {
    /// Human-readable refusal message.
    pub message: String,
}

impl CanonError {
    /// Constructs a canonicalisation error.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

fn canon_err(message: impl Into<String>) -> CanonError {
    CanonError::new(message)
}

/// Marks an explicit Python float value (IEEE double).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PyFloat(pub f64);

impl From<f64> for PyFloat {
    fn from(value: f64) -> Self {
        Self(value)
    }
}

/// JSON value model with Python's int/float distinction.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    /// JSON `null`.
    Null,
    /// JSON boolean.
    Bool(bool),
    /// An integer that fits in `i64` (Python int).
    Int(i64),
    /// An arbitrarily large Python int.
    BigInt(BigInt),
    /// An explicit Python float (IEEE double).
    Float(PyFloat),
    /// A JSON string (always valid UTF-8 in Rust).
    Str(String),
    /// A JSON array.
    Array(Vec<Value>),
    /// A JSON object; `BTreeMap` iteration is UTF-8 byte order, which equals
    /// Unicode code point order for valid strings.
    Object(Object),
}

impl Value {
    /// Returns the object map if this is an object.
    #[must_use]
    pub fn as_object(&self) -> Option<&Object> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }

    /// Returns the array slice if this is an array.
    #[must_use]
    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Self::Array(items) => Some(items),
            _ => None,
        }
    }

    /// Returns the string if this is a string.
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s),
            _ => None,
        }
    }

    /// Returns the integer if it fits in `i64`.
    #[must_use]
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(n) => Some(*n),
            Self::BigInt(n) => i64::try_from(n).ok(),
            _ => None,
        }
    }

    /// Returns the boolean if this is a boolean.
    #[must_use]
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }
}

impl From<i64> for Value {
    fn from(value: i64) -> Self {
        Self::Int(value)
    }
}

impl From<bool> for Value {
    fn from(value: bool) -> Self {
        Self::Bool(value)
    }
}

impl From<f64> for Value {
    fn from(value: f64) -> Self {
        Self::Float(PyFloat(value))
    }
}

impl From<&str> for Value {
    fn from(value: &str) -> Self {
        Self::Str(value.to_owned())
    }
}

impl From<String> for Value {
    fn from(value: String) -> Self {
        Self::Str(value)
    }
}

impl From<Vec<Value>> for Value {
    fn from(value: Vec<Value>) -> Self {
        Self::Array(value)
    }
}

impl From<Object> for Value {
    fn from(value: Object) -> Self {
        Self::Object(value)
    }
}

/// Returns the canonical JSON encoding of `value`.
pub fn dumps(value: &Value) -> Result<String, CanonError> {
    let mut out = String::new();
    serialize(value, &mut out, 0)?;
    Ok(out)
}

/// Returns UTF-8 bytes of [`dumps`].
pub fn canonical_bytes(value: &Value) -> Result<Vec<u8>, CanonError> {
    Ok(dumps(value)?.into_bytes())
}

fn python_float_repr(value: f64) -> Result<String, CanonError> {
    if value.is_nan() || value.is_infinite() {
        return Err(canon_err(
            "Out of range float values are not JSON compliant",
        ));
    }
    if value == 0.0 {
        if value.is_sign_negative() {
            return Ok("-0.0".to_owned());
        }
        return Ok("0.0".to_owned());
    }
    let negative = value < 0.0;
    let abs = value.abs();
    let text = format!("{abs:e}");
    let (mantissa, exponent_text) = text
        .split_once('e')
        .ok_or_else(|| canon_err("float formatting failed"))?;
    let exponent: i32 = exponent_text
        .parse()
        .map_err(|_| canon_err("float exponent parse failed"))?;
    let digits = mantissa.replacen('.', "", 1);
    let mut out;
    if !(-4..16).contains(&exponent) {
        let lead = if digits.len() > 1 {
            format!("{}.{}", &digits[..1], &digits[1..])
        } else {
            digits.clone()
        };
        let sign = if exponent < 0 { "-" } else { "+" };
        let mut mag = exponent.unsigned_abs().to_string();
        if mag.len() < 2 {
            mag.insert(0, '0');
        }
        out = format!("{lead}e{sign}{mag}");
    } else if exponent >= 0 {
        let prefix_len = usize::try_from(exponent).unwrap_or(0) + 1;
        if digits.len() <= prefix_len {
            let zero_count = prefix_len - digits.len();
            out = format!("{digits}{}.0", "0".repeat(zero_count));
        } else {
            out = format!("{}.{}", &digits[..prefix_len], &digits[prefix_len..]);
        }
    } else {
        let leading_zeros = usize::try_from(-exponent - 1).unwrap_or(0);
        out = format!("0.{}{digits}", "0".repeat(leading_zeros));
    }
    if negative {
        out.insert(0, '-');
    }
    Ok(out)
}

fn encode_json_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for r in value.chars() {
        match r {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ => {
                let code = u32::from(r);
                if !(0x20..0x7f).contains(&code) {
                    if code > 0xffff {
                        let adjusted = code - 0x10000;
                        let hi = 0xd800 + (adjusted >> 10);
                        let lo = 0xdc00 + (adjusted & 0x3ff);
                        out.push_str(&format!("\\u{hi:04x}\\u{lo:04x}"));
                    } else {
                        out.push_str(&format!("\\u{code:04x}"));
                    }
                } else {
                    out.push(r);
                }
            }
        }
    }
    out.push('"');
    out
}

fn serialize(value: &Value, out: &mut String, depth: usize) -> Result<(), CanonError> {
    enum Task<'a> {
        Value(&'a Value, usize),
        Key(&'a str),
        Raw(&'static str),
    }

    let mut stack = vec![Task::Value(value, depth)];
    while let Some(task) = stack.pop() {
        match task {
            Task::Raw(text) => out.push_str(text),
            Task::Key(key) => {
                out.push_str(&encode_json_string(key));
                out.push_str(": ");
            }
            Task::Value(value, depth) => {
                if depth > MAX_CANON_DEPTH {
                    return Err(canon_err("JSON nesting too deep"));
                }
                match value {
                    Value::Null => out.push_str("null"),
                    Value::Bool(true) => out.push_str("true"),
                    Value::Bool(false) => out.push_str("false"),
                    Value::Str(s) => out.push_str(&encode_json_string(s)),
                    Value::Float(f) => out.push_str(&python_float_repr(f.0)?),
                    Value::Int(n) => out.push_str(&n.to_string()),
                    Value::BigInt(n) => out.push_str(&n.to_string()),
                    Value::Array(items) => {
                        out.push('[');
                        stack.push(Task::Raw("]"));
                        for (i, item) in items.iter().enumerate().rev() {
                            stack.push(Task::Value(item, depth + 1));
                            if i > 0 {
                                stack.push(Task::Raw(", "));
                            }
                        }
                    }
                    Value::Object(map) => {
                        out.push('{');
                        stack.push(Task::Raw("}"));
                        for (i, (key, item)) in map.iter().enumerate().rev() {
                            stack.push(Task::Value(item, depth + 1));
                            stack.push(Task::Key(key));
                            if i > 0 {
                                stack.push(Task::Raw(", "));
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

struct Parser<'a> {
    text: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(text: &'a str) -> Self {
        Self {
            text,
            bytes: text.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\n' | b'\r' => self.pos += 1,
                _ => return,
            }
        }
    }

    fn errf(&self, message: impl fmt::Display) -> CanonError {
        canon_err(format!("{message} at position {}", self.pos))
    }

    fn parse_literal_value(&mut self, literal: &str, value: Value) -> Result<Value, CanonError> {
        if !self.text[self.pos..].starts_with(literal) {
            return Err(self.errf("Expecting value"));
        }
        self.pos += literal.len();
        Ok(value)
    }

    fn parse_document(&mut self) -> Result<Value, CanonError> {
        enum Container {
            Array(Vec<Value>),
            Object { map: Object, key: Option<String> },
        }
        enum Phase {
            Value,
            ObjectKey,
            Colon,
            AfterValue(Value),
        }

        let mut stack: Vec<Container> = Vec::new();
        let mut phase = Phase::Value;
        loop {
            match phase {
                Phase::Value => {
                    self.skip_ws();
                    let depth = stack.len();
                    if depth > MAX_CANON_DEPTH {
                        return Err(canon_err("JSON nesting too deep"));
                    }
                    if self.pos >= self.bytes.len() {
                        return Err(self.errf("Expecting value"));
                    }
                    let c = self.bytes[self.pos];
                    let value = match c {
                        b'{' => {
                            self.pos += 1;
                            self.skip_ws();
                            if self.pos < self.bytes.len() && self.bytes[self.pos] == b'}' {
                                self.pos += 1;
                                Value::Object(Object::new())
                            } else {
                                stack.push(Container::Object {
                                    map: Object::new(),
                                    key: None,
                                });
                                phase = Phase::ObjectKey;
                                continue;
                            }
                        }
                        b'[' => {
                            self.pos += 1;
                            self.skip_ws();
                            if self.pos < self.bytes.len() && self.bytes[self.pos] == b']' {
                                self.pos += 1;
                                Value::Array(Vec::new())
                            } else {
                                stack.push(Container::Array(Vec::new()));
                                phase = Phase::Value;
                                continue;
                            }
                        }
                        b'"' => Value::Str(self.parse_string()?),
                        b't' => self.parse_literal_value("true", Value::Bool(true))?,
                        b'f' => self.parse_literal_value("false", Value::Bool(false))?,
                        b'n' => self.parse_literal_value("null", Value::Null)?,
                        b'N' if self.text[self.pos..].starts_with("NaN") => {
                            return Err(canon_err("invalid constant: NaN"));
                        }
                        b'I' if self.text[self.pos..].starts_with("Infinity") => {
                            return Err(canon_err("invalid constant: Infinity"));
                        }
                        b'-' if self.text[self.pos..].starts_with("-Infinity") => {
                            return Err(canon_err("invalid constant: -Infinity"));
                        }
                        b'-' | b'0'..=b'9' => self.parse_number()?,
                        _ => return Err(self.errf("Expecting value")),
                    };
                    phase = Phase::AfterValue(value);
                }
                Phase::ObjectKey => {
                    self.skip_ws();
                    if self.pos >= self.bytes.len() || self.bytes[self.pos] != b'"' {
                        return Err(self.errf("Expecting property name enclosed in double quotes"));
                    }
                    let key = self.parse_string()?;
                    let Some(Container::Object {
                        map,
                        key: pending_key,
                    }) = stack.last_mut()
                    else {
                        return Err(canon_err("JSON nesting too deep"));
                    };
                    if map.contains_key(&key) {
                        return Err(canon_err(format!("duplicate key: {key}")));
                    }
                    *pending_key = Some(key);
                    phase = Phase::Colon;
                }
                Phase::Colon => {
                    self.skip_ws();
                    if self.pos >= self.bytes.len() || self.bytes[self.pos] != b':' {
                        return Err(self.errf("Expecting ':' delimiter"));
                    }
                    self.pos += 1;
                    phase = Phase::Value;
                }
                Phase::AfterValue(mut pending) => loop {
                    let Some(top_kind) = stack.last().map(|top| match top {
                        Container::Array(_) => true,
                        Container::Object { .. } => false,
                    }) else {
                        return Ok(pending);
                    };
                    if top_kind {
                        let Some(Container::Array(items)) = stack.last_mut() else {
                            return Err(canon_err("JSON nesting too deep"));
                        };
                        items.push(pending);
                        self.skip_ws();
                        if self.pos >= self.bytes.len() {
                            return Err(self.errf("Expecting ',' delimiter"));
                        }
                        match self.bytes[self.pos] {
                            b',' => {
                                self.pos += 1;
                                phase = Phase::Value;
                                break;
                            }
                            b']' => {
                                self.pos += 1;
                                let Some(Container::Array(items)) = stack.pop() else {
                                    return Err(canon_err("JSON nesting too deep"));
                                };
                                pending = Value::Array(items);
                            }
                            _ => return Err(self.errf("Expecting ',' delimiter")),
                        }
                    } else {
                        let Some(Container::Object { map, key }) = stack.last_mut() else {
                            return Err(canon_err("JSON nesting too deep"));
                        };
                        let Some(key) = key.take() else {
                            return Err(canon_err("JSON nesting too deep"));
                        };
                        map.insert(key, pending);
                        self.skip_ws();
                        if self.pos >= self.bytes.len() {
                            return Err(self.errf("Expecting ',' delimiter"));
                        }
                        match self.bytes[self.pos] {
                            b',' => {
                                self.pos += 1;
                                phase = Phase::ObjectKey;
                                break;
                            }
                            b'}' => {
                                self.pos += 1;
                                let Some(Container::Object { map, .. }) = stack.pop() else {
                                    return Err(canon_err("JSON nesting too deep"));
                                };
                                pending = Value::Object(map);
                            }
                            _ => return Err(self.errf("Expecting ',' delimiter")),
                        }
                    }
                },
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, CanonError> {
        self.pos += 1;
        let mut out = String::new();
        loop {
            if self.pos >= self.bytes.len() {
                return Err(self.errf("Unterminated string starting at"));
            }
            let c = self.bytes[self.pos];
            if c == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if c == b'\\' {
                self.pos += 1;
                if self.pos >= self.bytes.len() {
                    return Err(self.errf("Invalid \\escape"));
                }
                let esc = self.bytes[self.pos];
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let ch = self.parse_unicode_escape()?;
                        out.push(ch);
                    }
                    _ => return Err(self.errf("Invalid \\escape")),
                }
                self.pos += 1;
                continue;
            }
            if c < 0x20 {
                return Err(self.errf("Invalid control character"));
            }
            let ch = self.text[self.pos..]
                .chars()
                .next()
                .ok_or_else(|| self.errf("invalid string encoding: lone surrogate"))?;
            out.push(ch);
            self.pos += ch.len_utf8();
        }
    }

    fn parse_unicode_escape(&mut self) -> Result<char, CanonError> {
        // self.pos points at 'u'.
        if self.pos + 5 > self.bytes.len() {
            return Err(self.errf("Invalid \\uXXXX escape"));
        }
        let hex_part = &self.bytes[self.pos + 1..self.pos + 5];
        let Some(val) = parse_hex4(hex_part) else {
            return Err(self.errf("Invalid \\uXXXX escape"));
        };
        self.pos += 4;
        let mut r = u32::from(val);
        if (0xd800..=0xdbff).contains(&r) {
            if self.pos + 7 > self.bytes.len()
                || self.bytes[self.pos + 1] != b'\\'
                || self.bytes[self.pos + 2] != b'u'
            {
                return Err(canon_err("invalid string encoding: lone surrogate"));
            }
            let Some(low_val) = parse_hex4(&self.bytes[self.pos + 3..self.pos + 7]) else {
                return Err(canon_err("invalid string encoding: lone surrogate"));
            };
            if !(0xdc00..=0xdfff).contains(&low_val) {
                return Err(canon_err("invalid string encoding: lone surrogate"));
            }
            self.pos += 6;
            r = 0x10000 + ((r - 0xd800) << 10) + (u32::from(low_val) - 0xdc00);
        } else if (0xdc00..=0xdfff).contains(&r) {
            return Err(canon_err("invalid string encoding: lone surrogate"));
        }
        char::from_u32(r).ok_or_else(|| canon_err("invalid string encoding: lone surrogate"))
    }

    fn parse_number(&mut self) -> Result<Value, CanonError> {
        let start = self.pos;
        if self.bytes[self.pos] == b'-' {
            self.pos += 1;
        }
        if self.pos >= self.bytes.len() {
            return Err(self.errf("Expecting value"));
        }
        match self.bytes[self.pos] {
            b'0' => self.pos += 1,
            b'1'..=b'9' => {
                while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                    self.pos += 1;
                }
            }
            _ => return Err(self.errf("Expecting value")),
        }
        let mut is_float = false;
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b'.' {
            is_float = true;
            self.pos += 1;
            let digits_start = self.pos;
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
            if self.pos == digits_start {
                return Err(self.errf("Expecting value"));
            }
        }
        if self.pos < self.bytes.len()
            && (self.bytes[self.pos] == b'e' || self.bytes[self.pos] == b'E')
        {
            is_float = true;
            self.pos += 1;
            if self.pos < self.bytes.len()
                && (self.bytes[self.pos] == b'+' || self.bytes[self.pos] == b'-')
            {
                self.pos += 1;
            }
            let exp_start = self.pos;
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
            if self.pos == exp_start {
                return Err(self.errf("Expecting value"));
            }
        }
        let literal = &self.text[start..self.pos];
        if !is_float {
            if let Ok(n) = literal.parse::<i64>() {
                return Ok(Value::Int(n));
            }
            let n = literal
                .parse::<BigInt>()
                .map_err(|_| self.errf("Expecting value"))?;
            return Ok(Value::BigInt(n));
        }
        let f: f64 = literal.parse().map_err(|_| self.errf("Expecting value"))?;
        if !f.is_finite() {
            return Err(canon_err(format!("non-finite number: {literal}")));
        }
        Ok(Value::Float(PyFloat(f)))
    }
}

fn parse_hex4(bytes: &[u8]) -> Option<u16> {
    if bytes.len() != 4 {
        return None;
    }
    let mut value = 0u16;
    for &b in bytes {
        let nibble = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => return None,
        };
        value = (value << 4) | u16::from(nibble);
    }
    Some(value)
}

/// Parses one strict JSON object; duplicate keys, lone surrogates and
/// non-finite constants are refused.
pub fn loads(text: &str) -> Result<Object, CanonError> {
    let mut parser = Parser::new(text);
    let value = parser.parse_document()?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(canon_err(format!("Extra data at position {}", parser.pos)));
    }
    match value {
        Value::Object(obj) => Ok(obj),
        _ => Err(canon_err("top level JSON value must be an object")),
    }
}

/// Reports whether `text` parses strictly and re-serialises identically.
#[must_use]
pub fn roundtrips(text: &str) -> bool {
    let Ok(obj) = loads(text) else {
        return false;
    };
    let Ok(out) = dumps(&Value::Object(obj)) else {
        return false;
    };
    out == text
}
