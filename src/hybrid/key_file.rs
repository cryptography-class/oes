//! X-Wing key files: hex text between PEM-style lines.
//!
//! ```text
//! -----BEGIN PUBLIC KEY-----
//! 6b807c3891cc4e1c89085644b6639b4e8802bef575463ab5da26111aa072b637
//! ...
//! -----END PUBLIC KEY-----
//! ```
//!
//! A public key file holds the 1216-byte X-Wing encapsulation key, and a private
//! key file, labelled `PRIVATE KEY`, the 32-byte decapsulation key seed. The body
//! is lowercase hex in lines of 64 digits (32 bytes), the last line possibly
//! shorter, and every line ends with `\n`. Only the lines look like PEM: the body
//! is hex rather than Base64 DER, so other PEM tools can't read these files.
//!
//! On reading, hex digits may be in either case, lines may end with `\r\n`, and
//! blank lines and spaces around lines are ignored. The digits may be split
//! across lines in any way, as long as their total is right.

use std::fs::File;
use std::io::{self, Read, Write};
use std::path::Path;
use std::str;

use sha2::{Digest, Sha256};
use x_wing::{DECAPSULATION_KEY_SIZE, DecapsulationKey, ENCAPSULATION_KEY_SIZE, EncapsulationKey};

use super::errors::KeyFileError;
use super::hex;
use crate::secret::wipe;
use crate::stream::AtomicFile;

const PUBLIC_LABEL: &str = "PUBLIC KEY";
const PRIVATE_LABEL: &str = "PRIVATE KEY";
/// Key bytes per body line, written as twice as many hex digits.
const BYTES_PER_LINE: usize = 32;
/// Larger than any valid key file, even with `\r\n` and spacing.
const MAX_KEY_FILE_LEN: usize = 8 * 1024;

/// Writes the public key file for `key`.
///
/// # Errors
///
/// [`KeyFileError::Io`] if `path` exists and `overwrite` is false, or if writing
/// fails. No file appears at `path` on failure.
pub fn save_public_key(
    key: &EncapsulationKey,
    path: &Path,
    overwrite: bool,
) -> Result<(), KeyFileError> {
    let text = encode(PUBLIC_LABEL, key.as_bytes());
    let mut file = AtomicFile::create(path, overwrite)?;
    file.write_all(&text)?;
    file.commit()?;
    Ok(())
}

/// Writes the private key file for `key`. On Unix only the owner can read or
/// write the file (mode `0o600`). Windows has no mode bits, so there the file
/// takes the permissions of its directory. The text is erased from memory
/// afterwards.
///
/// # Errors
///
/// [`KeyFileError::Io`] if `path` exists and `overwrite` is false, or if writing
/// fails. No file appears at `path` on failure.
pub fn save_private_key(
    key: &DecapsulationKey,
    path: &Path,
    overwrite: bool,
) -> Result<(), KeyFileError> {
    let mut text = encode(PRIVATE_LABEL, key.as_bytes());
    let result = AtomicFile::create_private(path, overwrite).and_then(|mut file| {
        file.write_all(&text)?;
        file.commit()
    });
    wipe(&mut text);
    Ok(result?)
}

/// Reads a public key file.
///
/// # Errors
///
/// - [`KeyFileError::Io`] if the file can't be read; the message names the file.
/// - [`KeyFileError::TooLarge`] if the file is over 8 KiB. It isn't read.
/// - [`KeyFileError::Malformed`], [`KeyFileError::InvalidHex`] or
///   [`KeyFileError::InvalidLength`] if the text isn't a public key file of the
///   documented format.
/// - [`KeyFileError::Key`] if the key fails the FIPS 203 modulus check.
pub fn load_public_key(path: &Path) -> Result<EncapsulationKey, KeyFileError> {
    let text = read_limited(path)?;
    let mut bytes = [0u8; ENCAPSULATION_KEY_SIZE];
    decode(&text, PUBLIC_LABEL, &mut bytes)?;
    EncapsulationKey::try_from(&bytes).map_err(KeyFileError::Key)
}

/// Reads a private key file. The file text and the decoded seed are erased from
/// memory on success and on every error.
///
/// # Errors
///
/// - [`KeyFileError::Io`] if the file can't be read; the message names the file.
/// - [`KeyFileError::TooLarge`] if the file is over 8 KiB. It isn't read.
/// - [`KeyFileError::Malformed`], [`KeyFileError::InvalidHex`] or
///   [`KeyFileError::InvalidLength`] if the text isn't a private key file of the
///   documented format.
pub fn load_private_key(path: &Path) -> Result<DecapsulationKey, KeyFileError> {
    let mut text = read_limited(path)?;
    let mut seed = [0u8; DECAPSULATION_KEY_SIZE];
    let result =
        decode(&text, PRIVATE_LABEL, &mut seed).map(|()| DecapsulationKey::from_seed(seed));
    wipe(&mut text);
    wipe(&mut seed);
    result
}

/// Returns the SHA-256 hash of the 1216-byte encoding of `key`, which identifies
/// the recipient. Two people compare it over a channel they trust; a fingerprint
/// stored next to the data doesn't prove whose key it is.
pub fn fingerprint(key: &EncapsulationKey) -> [u8; 32] {
    Sha256::digest(key.as_bytes()).into()
}

/// Returns the key file text for `bytes`, allocated once so that no partial copy
/// is left behind for a private key.
fn encode(label: &str, bytes: &[u8]) -> Vec<u8> {
    let begin = format!("-----BEGIN {label}-----\n");
    let end = format!("-----END {label}-----\n");
    let lines = bytes.len().div_ceil(BYTES_PER_LINE);
    let mut text = Vec::with_capacity(begin.len() + 2 * bytes.len() + lines + end.len());
    text.extend_from_slice(begin.as_bytes());
    for chunk in bytes.chunks(BYTES_PER_LINE) {
        hex::encode_to(chunk, &mut text);
        text.push(b'\n');
    }
    text.extend_from_slice(end.as_bytes());
    text
}

/// Decodes key file text with `label` into `out`, which must hold exactly the
/// key's length. Nothing is copied out of `text` except into `out`.
fn decode(text: &[u8], label: &'static str, out: &mut [u8]) -> Result<(), KeyFileError> {
    let malformed = KeyFileError::Malformed { label };
    let text = str::from_utf8(text).map_err(|_| KeyFileError::Malformed { label })?;
    let mut lines = text
        .lines()
        .enumerate()
        .map(|(i, line)| (i + 1, line.trim()))
        .filter(|(_, line)| !line.is_empty());

    match lines.next() {
        Some((_, line)) if line == format!("-----BEGIN {label}-----") => {}
        _ => return Err(malformed),
    }
    let rest: Vec<(usize, &str)> = lines.collect();
    let Some(((_, last), body)) = rest.split_last() else {
        return Err(malformed);
    };
    if *last != format!("-----END {label}-----") {
        return Err(malformed);
    }

    let digits: usize = body.iter().map(|(_, line)| line.len()).sum();
    if digits != 2 * out.len() {
        return Err(KeyFileError::InvalidLength {
            expected: 2 * out.len(),
            actual: digits,
        });
    }
    // `n` counts digits across lines; the check above keeps `n / 2` inside `out`.
    let mut n = 0;
    for &(line, text) in body {
        for (i, &c) in text.as_bytes().iter().enumerate() {
            let value = hex::digit(c).ok_or(KeyFileError::InvalidHex {
                line,
                column: i + 1,
            })?;
            if n % 2 == 0 {
                out[n / 2] = value << 4;
            } else {
                out[n / 2] |= value;
            }
            n += 1;
        }
    }
    Ok(())
}

/// Reads a whole key file after checking its size, erasing what was read if
/// reading fails or the file turns out too large.
fn read_limited(path: &Path) -> Result<Vec<u8>, KeyFileError> {
    let with_path = |e: io::Error| io::Error::new(e.kind(), format!("{}: {e}", path.display()));
    let file = File::open(path).map_err(with_path)?;
    let len = file.metadata().map_err(with_path)?.len();
    if len > MAX_KEY_FILE_LEN as u64 {
        return Err(KeyFileError::TooLarge {
            max: MAX_KEY_FILE_LEN,
            actual: len,
        });
    }
    // One byte more than the limit, so a file that grew since the size check is
    // refused. The capacity covers it all, so the text is never reallocated,
    // which would leave a copy in freed memory.
    let mut text = Vec::with_capacity(MAX_KEY_FILE_LEN + 1);
    let result = file
        .take(MAX_KEY_FILE_LEN as u64 + 1)
        .read_to_end(&mut text);
    if let Err(e) = result {
        wipe(&mut text);
        return Err(with_path(e).into());
    }
    if text.len() > MAX_KEY_FILE_LEN {
        let actual = text.len() as u64;
        wipe(&mut text);
        return Err(KeyFileError::TooLarge {
            max: MAX_KEY_FILE_LEN,
            actual,
        });
    }
    Ok(text)
}
