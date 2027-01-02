use std::cell::Cell;
use std::collections::BTreeMap;
use std::fmt;
use std::io;

use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde::ser::{SerializeMap, SerializeSeq};
use serde::{Deserializer, Serialize, Serializer};
use serde_json::ser::{CharEscape, Formatter};

use crate::error::VerifyError;

/// UTF-8 Byte Order Mark (`U+FEFF`), forbidden by TUF / OLPC Canonical JSON (`rules/release-signing.md` §4.1).
const UTF8_BOM: [u8; 3] = [0xEF, 0xBB, 0xBF];

/// Strict, float-free, duplicate-key-free JSON value with deterministic `BTreeMap` key ordering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CanonValue {
    /// JSON `null`.
    Null,
    /// JSON boolean (`true` / `false`).
    Bool(bool),
    /// Signed 64-bit integer.
    Int(i64),
    /// Unsigned 64-bit integer.
    Uint(u64),
    /// UTF-8 JSON string.
    String(String),
    /// JSON array.
    Array(Vec<Self>),
    /// JSON object with keys sorted lexicographically by Unicode code point (UTF-8 byte order).
    Object(BTreeMap<String, Self>),
}

impl Serialize for CanonValue {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            Self::Null => serializer.serialize_unit(),
            Self::Bool(v) => serializer.serialize_bool(*v),
            Self::Int(v) => serializer.serialize_i64(*v),
            Self::Uint(v) => serializer.serialize_u64(*v),
            Self::String(s) => serializer.serialize_str(s),
            Self::Array(items) => {
                let mut seq = serializer.serialize_seq(Some(items.len()))?;
                for item in items {
                    seq.serialize_element(item)?;
                }
                seq.end()
            }
            Self::Object(map) => {
                let mut obj = serializer.serialize_map(Some(map.len()))?;
                for (k, v) in map {
                    obj.serialize_entry(k, v)?;
                }
                obj.end()
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StrictParseFailure {
    DuplicateKey,
    FloatNotAllowed,
}

struct StrictValueSeed<'a> {
    failure: &'a Cell<Option<StrictParseFailure>>,
}

impl<'de> DeserializeSeed<'de> for StrictValueSeed<'_> {
    type Value = CanonValue;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(StrictValueVisitor {
            failure: self.failure,
        })
    }
}

struct StrictValueVisitor<'a> {
    failure: &'a Cell<Option<StrictParseFailure>>,
}

impl<'de> Visitor<'de> for StrictValueVisitor<'_> {
    type Value = CanonValue;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a strict JSON value without floats or duplicate keys")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
        Ok(CanonValue::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
        Ok(CanonValue::Int(value))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
        Ok(CanonValue::Uint(value))
    }

    fn visit_f64<E>(self, _value: f64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.failure.set(Some(StrictParseFailure::FloatNotAllowed));
        Err(E::custom("floating-point numbers are not allowed"))
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(CanonValue::String(value.to_owned()))
    }

    fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
        Ok(CanonValue::String(value))
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(CanonValue::Null)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut items = Vec::new();
        while let Some(elem) = seq.next_element_seed(StrictValueSeed {
            failure: self.failure,
        })? {
            items.push(elem);
        }
        Ok(CanonValue::Array(items))
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut entries = BTreeMap::new();
        while let Some(key) = map.next_key::<String>()? {
            if entries.contains_key(&key) {
                self.failure.set(Some(StrictParseFailure::DuplicateKey));
                return Err(de::Error::custom("duplicate JSON object key"));
            }
            let value = map.next_value_seed(StrictValueSeed {
                failure: self.failure,
            })?;
            entries.insert(key, value);
        }
        Ok(CanonValue::Object(entries))
    }
}

/// Strictly parse UTF-8 JSON metadata bytes enforcing:
/// - bounded size (`bytes.len() <= max_bytes`),
/// - no UTF-8 BOM,
/// - valid UTF-8,
/// - no duplicate object keys at any nesting depth,
/// - no floating-point numbers anywhere,
/// - no trailing tokens after the root JSON value.
///
/// # Errors
/// Returns the corresponding [`VerifyError`] variant on any violation.
pub fn parse_strict_json(bytes: &[u8], max_bytes: usize) -> Result<CanonValue, VerifyError> {
    if bytes.len() > max_bytes {
        return Err(VerifyError::OversizedMetadata);
    }
    if bytes.starts_with(&UTF8_BOM) {
        return Err(VerifyError::BomNotAllowed);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| VerifyError::InvalidUtf8)?;

    let failure = Cell::new(None);
    let mut deserializer = serde_json::Deserializer::from_str(text);
    let Ok(value) = (StrictValueSeed { failure: &failure }).deserialize(&mut deserializer) else {
        return Err(match failure.get() {
            Some(StrictParseFailure::DuplicateKey) => VerifyError::DuplicateJsonKey,
            Some(StrictParseFailure::FloatNotAllowed) => VerifyError::FloatNotAllowed,
            None => VerifyError::MalformedJson,
        });
    };
    deserializer.end().map_err(|_| VerifyError::MalformedJson)?;
    Ok(value)
}

/// Custom `serde_json::ser::Formatter` implementing OLPC Canonical JSON (`securesystemslib` /
/// `python-tuf` / `rules/release-signing.md` Section 4.1).
///
/// Escapes ONLY `"` (`\"`) and `\` (`\\`); emits all other UTF-8 characters—including literal
/// `0x0A` LF bytes inside multi-line PEM `keyval.public` strings—verbatim without `\n` or `\uXXXX`
/// escaping.
struct OlpcFormatter;

impl Formatter for OlpcFormatter {
    fn write_char_escape<W>(&mut self, writer: &mut W, char_escape: CharEscape) -> io::Result<()>
    where
        W: ?Sized + io::Write,
    {
        match char_escape {
            CharEscape::Quote => writer.write_all(b"\\\""),
            CharEscape::ReverseSolidus => writer.write_all(b"\\\\"),
            CharEscape::Solidus => writer.write_all(b"/"),
            CharEscape::Backspace => writer.write_all(&[0x08]),
            CharEscape::FormFeed => writer.write_all(&[0x0C]),
            CharEscape::LineFeed => writer.write_all(&[0x0A]),
            CharEscape::CarriageReturn => writer.write_all(&[0x0D]),
            CharEscape::Tab => writer.write_all(&[0x09]),
            CharEscape::AsciiControl(byte) => writer.write_all(&[byte]),
        }
    }
}

/// Serialize a [`CanonValue`] into OLPC Canonical JSON bytes using `serde_json::Serializer::with_formatter`.
///
/// # Errors
/// Returns [`VerifyError::MalformedJson`] if serialization fails (unreachable for valid `CanonValue`).
pub fn to_olpc_canonical_json(value: &CanonValue) -> Result<Vec<u8>, VerifyError> {
    let mut buf = Vec::new();
    let mut serializer = serde_json::Serializer::with_formatter(&mut buf, OlpcFormatter);
    value
        .serialize(&mut serializer)
        .map_err(|_| VerifyError::MalformedJson)?;
    Ok(buf)
}

/// Convenience helper: parse strict JSON bytes and serialize them to OLPC Canonical JSON.
///
/// # Errors
/// Propagates [`parse_strict_json`] or [`to_olpc_canonical_json`] errors.
pub fn canonicalize_json_bytes(bytes: &[u8], max_bytes: usize) -> Result<Vec<u8>, VerifyError> {
    let value = parse_strict_json(bytes, max_bytes)?;
    to_olpc_canonical_json(&value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn olpc_formatter_escapes_only_quote_and_backslash_preserving_all_other_chars() {
        let mut fmt = OlpcFormatter;
        let cases: [(CharEscape, &[u8]); 9] = [
            (CharEscape::Quote, b"\\\""),
            (CharEscape::ReverseSolidus, b"\\\\"),
            (CharEscape::Solidus, b"/"),
            (CharEscape::Backspace, &[0x08]),
            (CharEscape::FormFeed, &[0x0C]),
            (CharEscape::LineFeed, &[0x0A]),
            (CharEscape::CarriageReturn, &[0x0D]),
            (CharEscape::Tab, &[0x09]),
            (CharEscape::AsciiControl(0x01), &[0x01]),
        ];
        for (esc, expected) in cases {
            let mut out = Vec::new();
            fmt.write_char_escape(&mut out, esc).unwrap();
            assert_eq!(out, expected);
        }
    }

    #[test]
    fn canonicalize_preserves_literal_lf_inside_pem_and_sorts_keys() {
        let input = br#"{ "z": -5, "a": true, "m": null, "arr": [1, "q\"w\\e"], "pem": "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n" }"#;
        let out = canonicalize_json_bytes(input, 4096).unwrap();
        let expected = b"{\"a\":true,\"arr\":[1,\"q\\\"w\\\\e\"],\"m\":null,\"pem\":\"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n\",\"z\":-5}";
        assert_eq!(out, expected);
    }

    #[test]
    fn parse_strict_json_rejects_bom_utf8_dups_floats_trailing_and_oversized() {
        struct ExpectDisplay;
        impl fmt::Display for ExpectDisplay {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                let failure = Cell::new(None);
                StrictValueVisitor { failure: &failure }.expecting(f)
            }
        }

        assert!(parse_strict_json(b"{}", 2).is_ok());
        assert_eq!(
            parse_strict_json(b"{}", 1),
            Err(VerifyError::OversizedMetadata)
        );
        assert!(ExpectDisplay.to_string().contains("strict JSON value"));
        assert_eq!(
            parse_strict_json(b"\xEF\xBB\xBF{}", 64),
            Err(VerifyError::BomNotAllowed)
        );
        assert_eq!(
            parse_strict_json(&[0xFF, 0xFE], 64),
            Err(VerifyError::InvalidUtf8)
        );
        assert_eq!(
            parse_strict_json(br#"{"a":1,"a":2}"#, 64),
            Err(VerifyError::DuplicateJsonKey)
        );
        assert_eq!(
            parse_strict_json(br#"{"outer":[{"k":1,"k":2}]}"#, 64),
            Err(VerifyError::DuplicateJsonKey)
        );
        assert_eq!(
            parse_strict_json(br#"{"a":1.0}"#, 64),
            Err(VerifyError::FloatNotAllowed)
        );
        assert_eq!(
            parse_strict_json(br#"{"a":[1e2]}"#, 64),
            Err(VerifyError::FloatNotAllowed)
        );
        assert_eq!(
            parse_strict_json(b"{} trailing", 64),
            Err(VerifyError::MalformedJson)
        );
        assert_eq!(
            parse_strict_json(br#"{"a":}"#, 64),
            Err(VerifyError::MalformedJson)
        );
    }
}
