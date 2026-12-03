use crate::hybrid::hex::{HexError, decode_into, encode};

// ---- encode ----

#[test]
fn encode_writes_lowercase_with_leading_zeros() {
    assert_eq!(encode(&[0x00, 0x0F, 0xA0, 0xFF]), "000fa0ff");
    assert_eq!(encode(&[]), "");
}

// ---- decode_into ----

#[test]
fn decode_into_reads_every_byte_in_either_case() {
    for byte in 0..=255u8 {
        for text in [format!("{byte:02x}"), format!("{byte:02X}")] {
            let mut out = [0u8; 1];
            assert_eq!(decode_into(&text, &mut out), Ok(()), "text {text}");
            assert_eq!(out, [byte], "text {text}");
        }
    }
}

#[test]
fn decode_into_refuses_wrong_length() {
    for text in ["", "a", "abc", "abcdef"] {
        let mut out = [0u8; 2];
        assert_eq!(decode_into(text, &mut out), Err(HexError), "text {text:?}");
    }
}

#[test]
fn decode_into_refuses_non_digits() {
    // "é" is two bytes in UTF-8, so these have the right length in bytes, and
    // "aéb" splits it across two digit pairs. None of them may panic.
    for text in ["ag", "g0", " a", "a ", "+1", "é", "aéb"] {
        let mut out = vec![0u8; text.len() / 2];
        assert_eq!(decode_into(text, &mut out), Err(HexError), "text {text:?}");
    }
}
