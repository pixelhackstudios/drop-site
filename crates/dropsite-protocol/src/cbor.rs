use std::collections::BTreeSet;
use std::io::Cursor;

use ciborium::Value;
use serde::{Deserialize, Serialize};

use crate::cbor_preflight::preflight_cbor_bounds_with_limits;
use crate::{MAX_CBOR_COLLECTION_ITEMS, MAX_CBOR_NESTING_DEPTH, ProtocolError};

/// Encode a value using deterministic CBOR (RFC 8949 §4.2.3 length-first map key ordering,
/// preserved for M1.2 wire compatibility) and enforce strict output byte bounds.
pub fn encode_cde_bounded<T: Serialize>(
    value: &T,
    max_bytes: usize,
) -> Result<Vec<u8>, ProtocolError> {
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

/// Strictly decode CBOR enforcing pre-parse byte limits, DURING-decode recursion limits
/// (`from_reader_with_recursion_limit`), complete input consumption, nesting depth, and
/// bounded collection item counts.
pub fn decode_bounded<T: for<'de> Deserialize<'de>>(
    bytes: &[u8],
    max_bytes: usize,
) -> Result<T, ProtocolError> {
    let val = decode_value_bounded(
        bytes,
        max_bytes,
        false,
        MAX_CBOR_NESTING_DEPTH,
        MAX_CBOR_COLLECTION_ITEMS,
    )?;
    val.deserialized()
        .map_err(|e| ProtocolError::Decode(e.to_string()))
}

/// Strictly decode canonical deterministic CBOR: enforces pre-decode byte, depth, and collection
/// bounds (zero-allocation preflight via `ciborium-ll`), complete input consumption, zero duplicate
/// map keys, AND byte-for-byte round-trip canonicality (`encode_cde_bounded(&decoded) == bytes`).
pub fn decode_canonical_bounded<T: Serialize + for<'de> Deserialize<'de>>(
    bytes: &[u8],
    max_bytes: usize,
) -> Result<T, ProtocolError> {
    decode_canonical_bounded_with_limits(
        bytes,
        max_bytes,
        MAX_CBOR_NESTING_DEPTH,
        MAX_CBOR_COLLECTION_ITEMS,
    )
}

/// Strictly decode canonical deterministic CBOR with tighter per-schema depth and collection item
/// limits enforced in zero-allocation preflight (`P2-01`).
pub fn decode_canonical_bounded_with_limits<T: Serialize + for<'de> Deserialize<'de>>(
    bytes: &[u8],
    max_bytes: usize,
    max_depth: usize,
    max_items: usize,
) -> Result<T, ProtocolError> {
    let val = decode_value_bounded(bytes, max_bytes, true, max_depth, max_items)?;
    validate_no_duplicate_keys(&val)?;
    let decoded: T = val
        .deserialized()
        .map_err(|e| ProtocolError::Decode(e.to_string()))?;
    let canonical = encode_cde_bounded(&decoded, max_bytes)?;
    if canonical != bytes {
        return Err(ProtocolError::Decode(
            "non-canonical CBOR representation rejected".into(),
        ));
    }
    Ok(decoded)
}

fn decode_value_bounded(
    bytes: &[u8],
    max_bytes: usize,
    strict_canonical: bool,
    max_depth: usize,
    max_items: usize,
) -> Result<Value, ProtocolError> {
    if bytes.len() > max_bytes {
        return Err(ProtocolError::FrameTooLarge {
            actual: bytes.len(),
            limit: max_bytes,
        });
    }
    let depth_limit = max_depth.min(MAX_CBOR_NESTING_DEPTH);
    let item_limit = max_items.min(MAX_CBOR_COLLECTION_ITEMS);
    // P1-05 / P2-01: Enforce depth, collection item counts, definite lengths, and exact consumption
    // BEFORE `ciborium::Value` allocates any heap memory.
    preflight_cbor_bounds_with_limits(bytes, strict_canonical, depth_limit, item_limit)?;
    let mut cursor = Cursor::new(bytes);
    let val: Value =
        ciborium::de::from_reader_with_recursion_limit(&mut cursor, depth_limit)
            .map_err(|e| match e {
                ciborium::de::Error::RecursionLimitExceeded => {
                    ProtocolError::DepthLimitExceeded { limit: depth_limit }
                }
                other => ProtocolError::Decode(other.to_string()),
            })?;
    if cursor.position() as usize != bytes.len() {
        return Err(ProtocolError::Decode(format!(
            "trailing bytes after CBOR value ({} unread)",
            bytes.len().saturating_sub(cursor.position() as usize)
        )));
    }
    let mut total_items = 0usize;
    validate_cbor_structure(&val, 0, &mut total_items, depth_limit, item_limit)?;
    Ok(val)
}

/// Recursively validate CBOR nesting depth against `MAX_CBOR_NESTING_DEPTH`.
pub fn validate_cbor_depth(val: &Value, depth: usize) -> Result<(), ProtocolError> {
    let mut total_items = 0usize;
    validate_cbor_structure(
        val,
        depth,
        &mut total_items,
        MAX_CBOR_NESTING_DEPTH,
        MAX_CBOR_COLLECTION_ITEMS,
    )
}

fn validate_cbor_structure(
    val: &Value,
    depth: usize,
    total_items: &mut usize,
    depth_limit: usize,
    item_limit: usize,
) -> Result<(), ProtocolError> {
    if depth > depth_limit {
        return Err(ProtocolError::DepthLimitExceeded { limit: depth_limit });
    }
    match val {
        Value::Array(items) => {
            *total_items = total_items.saturating_add(items.len());
            if *total_items > item_limit {
                return Err(ProtocolError::Decode(format!(
                    "CBOR collection item count exceeds limit ({item_limit})"
                )));
            }
            for item in items {
                validate_cbor_structure(item, depth + 1, total_items, depth_limit, item_limit)?;
            }
        }
        Value::Map(entries) => {
            *total_items = total_items.saturating_add(entries.len());
            if *total_items > item_limit {
                return Err(ProtocolError::Decode(format!(
                    "CBOR collection item count exceeds limit ({item_limit})"
                )));
            }
            for (k, v) in entries {
                validate_cbor_structure(k, depth + 1, total_items, depth_limit, item_limit)?;
                validate_cbor_structure(v, depth + 1, total_items, depth_limit, item_limit)?;
            }
        }
        Value::Tag(_, inner) => {
            validate_cbor_structure(inner, depth + 1, total_items, depth_limit, item_limit)?
        }
        _ => {}
    }
    Ok(())
}

fn validate_no_duplicate_keys(val: &Value) -> Result<(), ProtocolError> {
    match val {
        Value::Array(items) => {
            for item in items {
                validate_no_duplicate_keys(item)?;
            }
        }
        Value::Map(entries) => {
            let mut seen = BTreeSet::new();
            for (k, v) in entries {
                let mut key_bytes = Vec::new();
                ciborium::into_writer(k, &mut key_bytes)
                    .map_err(|e| ProtocolError::Decode(e.to_string()))?;
                if !seen.insert(key_bytes) {
                    return Err(ProtocolError::Decode(
                        "duplicate map key in CBOR frame".into(),
                    ));
                }
                validate_no_duplicate_keys(k)?;
                validate_no_duplicate_keys(v)?;
            }
        }
        Value::Tag(_, inner) => validate_no_duplicate_keys(inner)?,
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
            // RFC 8949 §4.2.3 length-first deterministic key ordering (preserved for M1.2 wire compat).
            keyed.sort_by(|a, b| a.0.len().cmp(&b.0.len()).then_with(|| a.0.cmp(&b.0)));
            Ok(Value::Map(
                keyed.into_iter().map(|(_, k, v)| (k, v)).collect(),
            ))
        }
        Value::Tag(tag, inner) => Ok(Value::Tag(
            tag,
            Box::new(canonicalize_value(*inner, depth + 1)?),
        )),
        other => Ok(other),
    }
}
