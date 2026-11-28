use ciborium_ll::{Decoder, Header};

use crate::{MAX_CBOR_COLLECTION_ITEMS, MAX_CBOR_NESTING_DEPTH, ProtocolError};

#[derive(Clone, Copy)]
enum Frame {
    Def(usize),
    ArrayIndef,
    MapIndef { expecting_value: bool },
}

/// Zero-allocation CBOR structural preflight using `ciborium-ll` (`P1-05`).
///
/// Enforces nesting depth (`<= MAX_CBOR_NESTING_DEPTH`), total collection item count
/// (`<= MAX_CBOR_COLLECTION_ITEMS`), declared length vs remaining bytes, canonical definite-length
/// rules, and exact input consumption BEFORE `ciborium::Value` allocates anything on the heap.
pub(crate) fn preflight_cbor_bounds(
    bytes: &[u8],
    strict_canonical: bool,
) -> Result<(), ProtocolError> {
    let mut dec = Decoder::from(bytes);
    let mut stack = [Frame::Def(0); MAX_CBOR_NESTING_DEPTH + 1];
    let mut depth = 0usize;
    let mut total_items = 0usize;
    let mut root_started = false;
    let mut scratch = [0u8; 256];

    loop {
        if depth > MAX_CBOR_NESTING_DEPTH {
            return Err(ProtocolError::DepthLimitExceeded {
                limit: MAX_CBOR_NESTING_DEPTH,
            });
        }
        let header = dec
            .pull()
            .map_err(|e| ProtocolError::Decode(format!("CBOR preflight syntax error: {e:?}")))?;

        if matches!(header, Header::Break) {
            if depth == 0 {
                return Err(ProtocolError::Decode("unexpected CBOR break at root".into()));
            }
            match stack[depth - 1] {
                Frame::ArrayIndef | Frame::MapIndef { expecting_value: false } => {
                    depth -= 1;
                    finish_item(&mut stack, &mut depth);
                    if depth == 0 {
                        break;
                    }
                    continue;
                }
                _ => {
                    return Err(ProtocolError::Decode(
                        "unexpected CBOR break inside definite or odd-length container".into(),
                    ));
                }
            }
        }

        // Count elements inside indefinite containers before descending.
        if depth > 0 {
            match &mut stack[depth - 1] {
                Frame::ArrayIndef => add_items(&mut total_items, 1)?,
                Frame::MapIndef { expecting_value } => {
                    if !*expecting_value {
                        add_items(&mut total_items, 1)?;
                    }
                    *expecting_value = !*expecting_value;
                }
                Frame::Def(_) => {}
            }
        } else {
            root_started = true;
        }

        let remaining = bytes.len().saturating_sub(dec.offset());
        match header {
            Header::Positive(_) | Header::Negative(_) | Header::Float(_) | Header::Simple(_) => {
                finish_item(&mut stack, &mut depth);
            }
            Header::Bytes(len) => {
                skip_bytes(&mut dec, len, remaining, strict_canonical, &mut total_items, &mut scratch)?;
                finish_item(&mut stack, &mut depth);
            }
            Header::Text(len) => {
                skip_text(&mut dec, len, remaining, strict_canonical, &mut total_items, &mut scratch)?;
                finish_item(&mut stack, &mut depth);
            }
            Header::Tag(_) => {
                push_frame(&mut stack, &mut depth, Frame::Def(1))?;
            }
            Header::Array(Some(len)) => {
                add_items(&mut total_items, len)?;
                if len > remaining {
                    return Err(ProtocolError::Decode(
                        "CBOR array length exceeds remaining frame bytes".into(),
                    ));
                }
                if len == 0 {
                    finish_item(&mut stack, &mut depth);
                } else {
                    push_frame(&mut stack, &mut depth, Frame::Def(len))?;
                }
            }
            Header::Array(None) => {
                if strict_canonical {
                    return Err(ProtocolError::Decode(
                        "indefinite-length CBOR array forbidden in canonical mode".into(),
                    ));
                }
                push_frame(&mut stack, &mut depth, Frame::ArrayIndef)?;
            }
            Header::Map(Some(pairs)) => {
                add_items(&mut total_items, pairs)?;
                let elems = pairs.checked_mul(2).ok_or_else(|| {
                    ProtocolError::Decode("CBOR map element count overflow".into())
                })?;
                if elems > remaining {
                    return Err(ProtocolError::Decode(
                        "CBOR map length exceeds remaining frame bytes".into(),
                    ));
                }
                if elems == 0 {
                    finish_item(&mut stack, &mut depth);
                } else {
                    push_frame(&mut stack, &mut depth, Frame::Def(elems))?;
                }
            }
            Header::Map(None) => {
                if strict_canonical {
                    return Err(ProtocolError::Decode(
                        "indefinite-length CBOR map forbidden in canonical mode".into(),
                    ));
                }
                push_frame(&mut stack, &mut depth, Frame::MapIndef { expecting_value: false })?;
            }
            Header::Break => unreachable!(),
        }

        if root_started && depth == 0 {
            break;
        }
    }

    if dec.offset() != bytes.len() {
        return Err(ProtocolError::Decode(format!(
            "trailing bytes after CBOR value ({} unread)",
            bytes.len().saturating_sub(dec.offset())
        )));
    }
    Ok(())
}

fn push_frame(
    stack: &mut [Frame; MAX_CBOR_NESTING_DEPTH + 1],
    depth: &mut usize,
    frame: Frame,
) -> Result<(), ProtocolError> {
    if *depth >= stack.len() {
        return Err(ProtocolError::DepthLimitExceeded {
            limit: MAX_CBOR_NESTING_DEPTH,
        });
    }
    stack[*depth] = frame;
    *depth += 1;
    Ok(())
}

fn finish_item(stack: &mut [Frame; MAX_CBOR_NESTING_DEPTH + 1], depth: &mut usize) {
    while *depth > 0 {
        match &mut stack[*depth - 1] {
            Frame::Def(rem) => {
                *rem = rem.saturating_sub(1);
                if *rem == 0 {
                    *depth -= 1;
                } else {
                    break;
                }
            }
            Frame::ArrayIndef | Frame::MapIndef { .. } => break,
        }
    }
}

fn add_items(total: &mut usize, add: usize) -> Result<(), ProtocolError> {
    let next = total.saturating_add(add);
    if next > MAX_CBOR_COLLECTION_ITEMS {
        return Err(ProtocolError::Decode(format!(
            "CBOR collection item count exceeds limit ({MAX_CBOR_COLLECTION_ITEMS})"
        )));
    }
    *total = next;
    Ok(())
}

fn skip_bytes(
    dec: &mut Decoder<&[u8]>,
    len: Option<usize>,
    remaining: usize,
    strict_canonical: bool,
    total_items: &mut usize,
    scratch: &mut [u8; 256],
) -> Result<(), ProtocolError> {
    match len {
        Some(n) if n > remaining => {
            return Err(ProtocolError::Decode("CBOR bytes length exceeds frame".into()));
        }
        None if strict_canonical => {
            return Err(ProtocolError::Decode(
                "indefinite-length CBOR bytes forbidden in canonical mode".into(),
            ));
        }
        _ => {}
    }
    let mut segs = dec.bytes(len);
    while let Some(mut seg) = segs
        .pull()
        .map_err(|e| ProtocolError::Decode(format!("CBOR bytes error: {e:?}")))?
    {
        if len.is_none() {
            add_items(total_items, 1)?;
        }
        while seg
            .pull(scratch)
            .map_err(|e| ProtocolError::Decode(format!("CBOR bytes read error: {e:?}")))?
            .is_some()
        {}
    }
    Ok(())
}

fn skip_text(
    dec: &mut Decoder<&[u8]>,
    len: Option<usize>,
    remaining: usize,
    strict_canonical: bool,
    total_items: &mut usize,
    scratch: &mut [u8; 256],
) -> Result<(), ProtocolError> {
    match len {
        Some(n) if n > remaining => {
            return Err(ProtocolError::Decode("CBOR text length exceeds frame".into()));
        }
        None if strict_canonical => {
            return Err(ProtocolError::Decode(
                "indefinite-length CBOR text forbidden in canonical mode".into(),
            ));
        }
        _ => {}
    }
    let mut segs = dec.text(len);
    while let Some(mut seg) = segs
        .pull()
        .map_err(|e| ProtocolError::Decode(format!("CBOR text error: {e:?}")))?
    {
        if len.is_none() {
            add_items(total_items, 1)?;
        }
        while seg
            .pull(scratch)
            .map_err(|e| ProtocolError::Decode(format!("CBOR text UTF-8 error: {e:?}")))?
            .is_some()
        {}
    }
    Ok(())
}
