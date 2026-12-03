use std::fs;

use x_wing::Ciphertext;

use super::to_hex;
use crate::hybrid::Metadata;
use crate::hybrid::errors::MetadataError;
use crate::stream::test_util::TempDir;

const IV: &str = "0102030405060708090a0b0c";
const TAG: &str = "f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0";

/// Recognises the expected error of one invalid-input case.
type Check = fn(&MetadataError) -> bool;

/// Fixed metadata: nonce 01..0c, tag all 0xF0, X-Wing ciphertext all 0xAB.
fn sample() -> Metadata {
    Metadata {
        iv: std::array::from_fn(|i| i as u8 + 1),
        tag: [0xF0; 16],
        kem_ciphertext: Ciphertext::from([0xAB; 1120]),
        size: 135,
        header_length: 0,
        trailer_length: 0,
        recipient: None,
    }
}

fn kem_ciphertext_hex() -> String {
    "ab".repeat(1120)
}

/// [`sample`] as JSON in the documented layout.
fn sample_json() -> String {
    format!(
        concat!(
            "{{\n",
            "  \"version\": 2,\n",
            "  \"cipher\": \"aes-256\",\n",
            "  \"mode\": \"gcm\",\n",
            "  \"padding_scheme\": \"none\",\n",
            "  \"iv\": \"{iv}\",\n",
            "  \"tag\": \"{tag}\",\n",
            "  \"kem\": \"x-wing\",\n",
            "  \"kem_ciphertext\": \"{kem}\",\n",
            "  \"size\": 135,\n",
            "  \"header_length\": 0,\n",
            "  \"trailer_length\": 0\n",
            "}}\n",
        ),
        iv = IV,
        tag = TAG,
        kem = kem_ciphertext_hex()
    )
}

/// Returns [`sample_json`] with `from` replaced by `to`, checking that `from` occurs.
fn edit(from: &str, to: &str) -> String {
    let json = sample_json();
    assert!(json.contains(from), "sample has no {from:?}");
    json.replacen(from, to, 1)
}

// ---- parse ----

#[test]
fn parse_reads_documented_layout() {
    assert_eq!(
        Metadata::parse(sample_json().as_bytes()).ok(),
        Some(sample())
    );
}

#[test]
fn parse_accepts_alias_missing_padding_uppercase_and_unknown_fields() {
    let variants = [
        edit("\"aes-256\"", "\"std-aes-256\""),
        edit("  \"padding_scheme\": \"none\",\n", ""),
        edit(IV, &IV.to_uppercase()),
        edit("  \"size\"", "  \"extra\": [1, {\"a\": null}],\n  \"size\""),
    ];
    for (i, text) in variants.iter().enumerate() {
        let parsed = Metadata::parse(text.as_bytes());
        assert_eq!(parsed.ok(), Some(sample()), "variant {i}");
    }
}

#[test]
fn parse_refuses_invalid_metadata() {
    let kem = kem_ciphertext_hex();
    let mut too_large = sample_json();
    too_large.push_str(&" ".repeat(Metadata::MAX_LEN));

    let cases: Vec<(&str, String, Check)> = vec![
        ("version 1", edit("\"version\": 2", "\"version\": 1"), |e| {
            matches!(e, MetadataError::UnsupportedVersion(1))
        }),
        ("version 3", edit("\"version\": 2", "\"version\": 3"), |e| {
            matches!(e, MetadataError::UnsupportedVersion(3))
        }),
        (
            "cipher",
            edit("\"aes-256\"", "\"aes-128\""),
            |e| matches!(e, MetadataError::Unsupported { field: "cipher", value } if value == "aes-128"),
        ),
        ("mode", edit("\"gcm\"", "\"cbc\""), |e| {
            matches!(e, MetadataError::Unsupported { field: "mode", .. })
        }),
        ("padding", edit("\"none\"", "\"pkcs7\""), |e| {
            matches!(
                e,
                MetadataError::Unsupported {
                    field: "padding_scheme",
                    ..
                }
            )
        }),
        ("kem", edit("\"x-wing\"", "\"ml-kem-768\""), |e| {
            matches!(e, MetadataError::Unsupported { field: "kem", .. })
        }),
        ("no kem", edit("  \"kem\": \"x-wing\",\n", ""), |e| {
            matches!(e, MetadataError::Missing("kem"))
        }),
        ("no iv", edit(&format!("  \"iv\": \"{IV}\",\n"), ""), |e| {
            matches!(e, MetadataError::Missing("iv"))
        }),
        (
            "no kem_ciphertext",
            edit(&format!("  \"kem_ciphertext\": \"{kem}\",\n"), ""),
            |e| matches!(e, MetadataError::Missing("kem_ciphertext")),
        ),
        ("short iv", edit(IV, &IV[2..]), |e| {
            matches!(
                e,
                MetadataError::InvalidHex {
                    field: "iv",
                    expected_len: 12
                }
            )
        }),
        ("tag digit", edit("\"f0f0", "\"x0f0"), |e| {
            matches!(
                e,
                MetadataError::InvalidHex {
                    field: "tag",
                    expected_len: 16
                }
            )
        }),
        ("short kem_ciphertext", edit(&kem, &kem[2..]), |e| {
            matches!(
                e,
                MetadataError::InvalidHex {
                    field: "kem_ciphertext",
                    expected_len: 1120
                }
            )
        }),
        (
            "recipient",
            edit(
                "\"trailer_length\": 0",
                "\"trailer_length\": 0, \"recipient\": \"abcd\"",
            ),
            |e| {
                matches!(
                    e,
                    MetadataError::InvalidHex {
                        field: "recipient",
                        expected_len: 32
                    }
                )
            },
        ),
        (
            "negative size",
            edit("\"size\": 135", "\"size\": -1"),
            |e| matches!(e, MetadataError::OutOfRange("size")),
        ),
        (
            "negative trailer",
            edit("\"trailer_length\": 0", "\"trailer_length\": -1"),
            |e| matches!(e, MetadataError::OutOfRange("trailer_length")),
        ),
        (
            "clear parts over size",
            edit("\"header_length\": 0", "\"header_length\": 100").replacen(
                "\"trailer_length\": 0",
                "\"trailer_length\": 36",
                1,
            ),
            |e| {
                matches!(
                    e,
                    MetadataError::OutOfRange("header_length + trailer_length")
                )
            },
        ),
        // 2^36 bytes, just over the GCM limit of 2^36 - 32.
        (
            "over GCM limit",
            edit("\"size\": 135", "\"size\": 68719476736"),
            |e| matches!(e, MetadataError::OutOfRange("the encrypted length")),
        ),
        ("too large", too_large, |e| {
            matches!(e, MetadataError::TooLarge { max: 16384, .. })
        }),
        // The same fields as a positional array, which serde alone would accept.
        (
            "array",
            format!(
                "[2, \"aes-256\", \"gcm\", \"none\", \"{IV}\", \"{TAG}\", \"x-wing\", \"{kem}\", 135, 0, 0, null]"
            ),
            |e| matches!(e, MetadataError::Json(e) if e.to_string().contains("JSON object")),
        ),
        ("truncated", sample_json()[..100].to_owned(), |e| {
            matches!(e, MetadataError::Json(_))
        }),
        (
            "size as string",
            edit("\"size\": 135", "\"size\": \"135\""),
            |e| matches!(e, MetadataError::Json(_)),
        ),
        ("no size", edit("  \"size\": 135,\n", ""), |e| {
            matches!(e, MetadataError::Json(_))
        }),
        (
            "repeated field",
            edit("  \"size\": 135,", "  \"size\": 135,\n  \"size\": 135,"),
            |e| matches!(e, MetadataError::Json(_)),
        ),
    ];

    for (name, text, check) in &cases {
        match Metadata::parse(text.as_bytes()) {
            Ok(_) => panic!("{name}: parsed"),
            Err(e) => assert!(check(&e), "{name}: {e:?}"),
        }
    }
}

// ---- load ----

#[test]
fn load_reads_a_file_and_refuses_a_large_one_unread() {
    let dir = TempDir::new("meta-load");
    let path = dir.path().join("a.metadata");
    fs::write(&path, sample_json()).unwrap();
    assert_eq!(Metadata::load(&path).ok(), Some(sample()));

    fs::write(&path, vec![b' '; Metadata::MAX_LEN + 1]).unwrap();
    assert!(matches!(
        Metadata::load(&path),
        Err(MetadataError::TooLarge { actual: 16385, .. })
    ));
}

#[test]
fn load_names_a_missing_file() {
    let dir = TempDir::new("meta-missing");
    match Metadata::load(&dir.path().join("absent.metadata")) {
        Err(MetadataError::Io(e)) => assert!(e.to_string().contains("absent.metadata"), "{e}"),
        other => panic!("{other:?}"),
    }
}

// ---- to_json ----

#[test]
fn to_json_writes_documented_layout() {
    assert_eq!(sample().to_json().unwrap(), sample_json());
}

#[test]
fn to_json_writes_recipient_last_and_parse_reads_it() {
    let mut metadata = sample();
    metadata.recipient = Some([0xCD; 32]);
    let json = metadata.to_json().unwrap();
    let expected = sample_json().replacen(
        "  \"trailer_length\": 0\n",
        &format!(
            "  \"trailer_length\": 0,\n  \"recipient\": \"{}\"\n",
            to_hex(&[0xCD; 32])
        ),
        1,
    );
    assert_eq!(json, expected);
    assert_eq!(Metadata::parse(json.as_bytes()).ok(), Some(metadata));
}

#[test]
fn to_json_refuses_lengths_out_of_range() {
    let cases: [(u64, u64, u64, &str); 3] = [
        (100, 101, 0, "header_length + trailer_length"),
        (u64::MAX, u64::MAX, 1, "header_length + trailer_length"),
        (1 << 63, (1 << 63) - 32, 0, "size"),
    ];
    for (size, header_length, trailer_length, field) in cases {
        let mut metadata = sample();
        metadata.size = size;
        metadata.header_length = header_length;
        metadata.trailer_length = trailer_length;
        let result = metadata.to_json();
        assert!(
            matches!(result, Err(MetadataError::OutOfRange(f)) if f == field),
            "size {size}, header {header_length}, trailer {trailer_length}: {result:?}"
        );
    }
}

// ---- encrypted_len ----

#[test]
fn encrypted_len_subtracts_clear_parts_and_stops_at_zero() {
    let mut metadata = sample();
    metadata.header_length = 10;
    metadata.trailer_length = 5;
    assert_eq!(metadata.encrypted_len(), 120);
    metadata.trailer_length = u64::MAX;
    assert_eq!(metadata.encrypted_len(), 0);
}
