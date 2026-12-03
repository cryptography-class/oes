use std::fs;
use std::path::PathBuf;
use std::str;

use x_wing::{DecapsulationKey, EncapsulationKey};

use super::to_hex;
use crate::hybrid::errors::KeyFileError;
use crate::hybrid::{
    fingerprint, load_private_key, load_public_key, save_private_key, save_public_key,
};
use crate::stream::test_util::TempDir;

/// SHA-256 of the 1216-byte public key derived from [`seed`], computed from its
/// hex with Python's `hashlib`.
const FINGERPRINT: &str = "c9a3565ffde4f72b51661be391ee13e46378d7f06dd5c8bf5af9d2cfb5b8336b";

/// Recognises the expected error of one invalid-input case.
type Check = fn(&KeyFileError) -> bool;

/// A fixed private key seed: the bytes 0 to 31.
fn seed() -> [u8; 32] {
    std::array::from_fn(|i| i as u8)
}

fn public_key() -> EncapsulationKey {
    DecapsulationKey::from_seed(seed())
        .encapsulation_key()
        .clone()
}

/// The public key file for [`public_key`] in the documented layout: 38 lines of
/// 64 lowercase hex digits between the label lines.
fn public_key_text() -> String {
    let hex = to_hex(public_key().as_bytes());
    let lines: Vec<&str> = hex
        .as_bytes()
        .chunks(64)
        .map(|line| str::from_utf8(line).unwrap())
        .collect();
    format!(
        "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
        lines.join("\n")
    )
}

fn write(dir: &TempDir, name: &str, text: impl AsRef<[u8]>) -> PathBuf {
    let path = dir.path().join(name);
    fs::write(&path, text).unwrap();
    path
}

// ---- save_public_key ----

#[test]
fn save_public_key_writes_documented_layout() {
    let dir = TempDir::new("pub-save");
    let path = dir.path().join("a.pub");
    save_public_key(&public_key(), &path, false).unwrap();
    assert_eq!(fs::read_to_string(&path).unwrap(), public_key_text());
}

// ---- save_private_key ----

#[test]
fn save_private_key_writes_one_line_of_hex() {
    let dir = TempDir::new("priv-save");
    let path = dir.path().join("a.key");
    save_private_key(&DecapsulationKey::from_seed(seed()), &path, false).unwrap();
    let expected = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        to_hex(&seed())
    );
    assert_eq!(fs::read_to_string(&path).unwrap(), expected);
}

// ---- load_public_key ----

#[test]
fn load_public_key_accepts_crlf_uppercase_and_any_line_split() {
    let text = public_key_text();
    let lines: Vec<&str> = text.lines().collect();
    let (begin, rest) = lines.split_first().unwrap();
    let (end, body) = rest.split_last().unwrap();
    // The body as one uppercase line, then the same with lines of 3 digits.
    let joined = body.concat().to_uppercase();
    let short_lines: Vec<&str> = joined
        .as_bytes()
        .chunks(3)
        .map(|line| str::from_utf8(line).unwrap())
        .collect();
    let variants = [
        text.clone(),
        format!("\r\n{begin}\r\n  {joined}  \r\n\r\n{end}\r\n"),
        format!("{begin}\n{}\n{end}", short_lines.join("\n")),
    ];

    let dir = TempDir::new("pub-variants");
    for (i, text) in variants.iter().enumerate() {
        let key = load_public_key(&write(&dir, &format!("{i}.pub"), text)).unwrap();
        assert!(key == public_key(), "variant {i}");
    }
}

#[test]
fn load_public_key_refuses_invalid_files() {
    let text = public_key_text();
    let lines: Vec<&str> = text.lines().collect();
    let without = |skip: usize| {
        let kept: Vec<&str> = (0..lines.len())
            .filter(|&i| i != skip)
            .map(|i| lines[i])
            .collect();
        kept.join("\n") + "\n"
    };
    // Line 3 of the file, column 5.
    let mut bad_digit = lines.clone();
    let line = format!("{}g{}", &lines[2][..4], &lines[2][5..]);
    bad_digit[2] = &line;
    // A key whose ML-KEM-768 part fails the FIPS 203 modulus check: every
    // 12-bit coefficient is 0xFFF, above q = 3329.
    let invalid_key = format!(
        "-----BEGIN PUBLIC KEY-----\n{}-----END PUBLIC KEY-----\n",
        format!("{}\n", "ff".repeat(32)).repeat(38)
    );

    let cases: [(&str, Vec<u8>, Check); 7] = [
        ("empty", Vec::new(), |e| {
            matches!(
                e,
                KeyFileError::Malformed {
                    label: "PUBLIC KEY"
                }
            )
        }),
        ("not UTF-8", vec![0xFF; 10], |e| {
            matches!(e, KeyFileError::Malformed { .. })
        }),
        ("no END line", without(lines.len() - 1).into_bytes(), |e| {
            matches!(e, KeyFileError::Malformed { .. })
        }),
        (
            "bad digit",
            (bad_digit.join("\n") + "\n").into_bytes(),
            |e| matches!(e, KeyFileError::InvalidHex { line: 3, column: 5 }),
        ),
        ("short body", without(1).into_bytes(), |e| {
            matches!(
                e,
                KeyFileError::InvalidLength {
                    expected: 2432,
                    actual: 2368
                }
            )
        }),
        ("too large", vec![b'\n'; 8 * 1024 + 1], |e| {
            matches!(
                e,
                KeyFileError::TooLarge {
                    max: 8192,
                    actual: 8193
                }
            )
        }),
        ("modulus check", invalid_key.into_bytes(), |e| {
            matches!(e, KeyFileError::Key(x_wing::Error::InvalidEncapsulationKey))
        }),
    ];

    let dir = TempDir::new("pub-invalid");
    for (i, (name, text, check)) in cases.iter().enumerate() {
        let result = load_public_key(&write(&dir, &format!("{i}.pub"), text));
        let err = result.err().unwrap_or_else(|| panic!("{name}: loaded"));
        assert!(check(&err), "{name}: {err:?}");
    }
}

#[test]
fn load_public_key_names_a_missing_file() {
    let dir = TempDir::new("pub-missing");
    let path = dir.path().join("absent.pub");
    match load_public_key(&path) {
        Err(KeyFileError::Io(e)) => assert!(e.to_string().contains("absent.pub"), "{e}"),
        other => panic!("{other:?}"),
    }
}

// ---- load_private_key ----

#[test]
fn load_private_key_round_trips_with_save() {
    let seed: [u8; 32] = std::array::from_fn(|i| 0xA0 ^ i as u8);
    let key = DecapsulationKey::from_seed(seed);
    let dir = TempDir::new("priv-load");
    let path = dir.path().join("a.key");
    save_private_key(&key, &path, false).unwrap();

    let loaded = load_private_key(&path).unwrap();
    assert_eq!(loaded.as_bytes(), &seed);
    assert!(loaded.encapsulation_key() == key.encapsulation_key());
}

#[test]
fn load_private_key_refuses_a_public_key_file() {
    let dir = TempDir::new("priv-label");
    let path = write(&dir, "a.pub", public_key_text());
    assert!(matches!(
        load_private_key(&path),
        Err(KeyFileError::Malformed {
            label: "PRIVATE KEY"
        })
    ));
}

// ---- fingerprint ----

#[test]
fn fingerprint_known_answer_fixed_seed() {
    assert_eq!(to_hex(&fingerprint(&public_key())), FINGERPRINT);
}
