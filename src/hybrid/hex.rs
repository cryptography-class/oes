// Hexadecimal text for the key files and the metadata. Errors say only that the
// text is invalid, never what it holds, since it may be a private key.

const DIGITS: &[u8; 16] = b"0123456789abcdef";

/// Hex text that has the wrong length or a character that isn't a hex digit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct HexError;

/// Returns `bytes` as lowercase hex.
pub(super) fn encode(bytes: &[u8]) -> String {
    let mut out = Vec::with_capacity(2 * bytes.len());
    encode_to(bytes, &mut out);
    out.into_iter().map(char::from).collect()
}

/// Appends `bytes` to `out` as lowercase hex.
pub(super) fn encode_to(bytes: &[u8], out: &mut Vec<u8>) {
    for &byte in bytes {
        out.push(DIGITS[usize::from(byte >> 4)]);
        out.push(DIGITS[usize::from(byte & 0x0F)]);
    }
}

/// Returns the value of one hex digit in either case, or `None` for any other byte.
pub(super) fn digit(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Decodes `text`, which must be exactly `2 * out.len()` hex digits in either
/// case, into `out`. The length is checked before anything is written; after a
/// bad digit `out` holds the bytes decoded so far.
pub(super) fn decode_into(text: &str, out: &mut [u8]) -> Result<(), HexError> {
    let text = text.as_bytes();
    if text.len() != 2 * out.len() {
        return Err(HexError);
    }
    for (pair, byte) in text.chunks_exact(2).zip(out.iter_mut()) {
        let high = digit(pair[0]).ok_or(HexError)?;
        let low = digit(pair[1]).ok_or(HexError)?;
        *byte = (high << 4) | low;
    }
    Ok(())
}
