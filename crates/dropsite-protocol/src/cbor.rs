use ciborium::Value;
use serde::{Deserialize, Serialize};

use crate::{MAX_CBOR_NESTING_DEPTH, ProtocolError};

/// Encode a value using Core Deterministic Encoding (RFC 8949 §4.2):
/// canonicalizes map key ordering by encoded key bytes (shortest first, then lexicographical)
/// and enforces strict output byte bounds.
pub fn encode_cde_bounded<T: Serialize>(value: &T, max_bytes: usize) -> Result<Vec<u8>, ProtocolError> {
    let raw_val = Value::serialized(value).map_err(|e| ProtocolError::Encode(e.to_string()))?;
    let canonical = canonicalize_value(raw_val, 0)?;
    let mut out = Vec::new();
    ciborium::into_writer(&canonical, &mut out)
        .map_err(|e| ProtocolError::Encode(e.to_string()))?;
    if out.len() > max_bytes {
        return Err(ProtocolError::FrameTooLarge {
            actual: out.len(),
            limit: max_bytes,
        });
    }
    Ok(out)
}

/// Strictly decode CBOR enforcing pre-parse size limits and maximum nesting depth.
pub fn decode_bounded<T: for<'de> Deserialize<'de>>(
    bytes: &[u8],
    max_bytes: usize,
) -> Result<T, ProtocolError> {
    if bytes.len() > max_bytes {
        return Err(ProtocolError::FrameTooLarge {
            actual: bytes.len(),
            limit: max_bytes,
        });
    }
    let val: Value =
        ciborium::from_reader(bytes).map_err(|e| ProtocolError::Decode(e.to_string()))?;
    validate_cbor_depth(&val, 0)?;
    val.deserialized()
        .map_err(|e| ProtocolError::Decode(e.to_string()))
}

/// Recursively validate CBOR nesting depth against `MAX_CBOR_NESTING_DEPTH`.
pub fn validate_cbor_depth(val: &Value, depth: usize) -> Result<(), ProtocolError> {
    if depth > MAX_CBOR_NESTING_DEPTH {
        return Err(ProtocolError::DepthLimitExceeded {
            limit: MAX_CBOR_NESTING_DEPTH,
        });
    }
    match val {
        Value::Array(items) => {
            for item in items {
                validate_cbor_depth(item, depth + 1)?;
            }
        }
        Value::Map(entries) => {
            for (k, v) in entries {
                validate_cbor_depth(k, depth + 1)?;
                validate_cbor_depth(v, depth + 1)?;
            }
        }
        Value::Tag(_, inner) => validate_cbor_depth(inner, depth + 1)?,
        _ => {}
    }
    Ok(())
}

fn canonicalize_value(val: Value, depth: usize) -> Result<Value, ProtocolError> {
    if depth > MAX_CBOR_NESTING_DEPTH {
        return Err(ProtocolError::DepthLimitExceeded {
            limit: MAX_CBOR_NESTING_DEPTH,
        });
    }
    match val {
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(canonicalize_value(item, depth + 1)?);
            }
            Ok(Value::Array(out))
        }
        Value::Map(entries) => {
            let mut keyed: Vec<(Vec<u8>, Value, Value)> = Vec::with_capacity(entries.len());
            for (k, v) in entries {
                let ck = canonicalize_value(k, depth + 1)?;
                let cv = canonicalize_value(v, depth + 1)?;
                let mut k_bytes = Vec::new();
                ciborium::into_writer(&ck, &mut k_bytes)
                    .map_err(|e| ProtocolError::Encode(e.to_string()))?;
                keyed.push((k_bytes, ck, cv));
            }
            // RFC 8949 §4.2.1: sort map keys by length-first, then bytewise lexicographical order.
            keyed.sort_by(|a, b| a.0.len().cmp(&b.0.len()).then_with(|| a.0.cmp(&b.0)));
            Ok(Value::Map(
                keyed.into_iter().map(|(_, k, v)| (k, v)).collect(),
            ))
        }
        Value::Tag(tag, inner) => Ok(Value::Tag(tag, Box::new(canonicalize_value(*inner, depth + 1)?))),
        other => Ok(other),
    }
}
