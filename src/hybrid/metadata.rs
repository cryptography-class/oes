//! The JSON metadata file written next to a hybrid encrypted file.
//!
//! ```text
//! {
//!   "version": 2,
//!   "cipher": "aes-256",
//!   "mode": "gcm",
//!   "padding_scheme": "none",
//!   "iv": "<12 bytes as hex>",
//!   "tag": "<16 bytes as hex>",
//!   "kem": "x-wing",
//!   "kem_ciphertext": "<1120 bytes as hex>",
//!   "size": <original file length>,
//!   "header_length": <bytes left in the clear at the start>,
//!   "trailer_length": <bytes left in the clear at the end>,
//!   "recipient": "<32-byte public key fingerprint as hex, optional>"
//! }
//! ```
//!
//! The fields come in this order, indented by two spaces, with a newline after
//! the closing brace. Hex is lowercase. The encrypted file holds the first
//! `header_length` bytes in the clear, then the ciphertext of the next
//! `size - header_length - trailer_length` bytes, then the last `trailer_length`
//! bytes in the clear. The tag isn't stored in the encrypted file.
//!
//! On reading, `std-aes-256` is accepted as another name for `aes-256`, a missing
//! `padding_scheme` means `none`, hex may be in either case, and unknown fields
//! are ignored. A known field that appears twice is refused; a repeated unknown
//! field isn't noticed.
//!
//! The metadata isn't authenticated: the AAD is empty and the tag covers only
//! the ciphertext. A changed `iv`, `tag` or `kem_ciphertext` still fails the tag
//! check, because each changes the key, the keystream or the tag compared. The
//! clear parts and the three lengths aren't protected at all: clear bytes added
//! or changed at either end of the encrypted file, with the lengths changed to
//! match, go undetected.

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

use serde::{Deserialize, Serialize};
use x_wing::{CIPHERTEXT_SIZE, Ciphertext};

use super::errors::MetadataError;
use super::hex;
use crate::modes::gcm::{MAX_PLAINTEXT_LEN, NONCE_LEN, TAG_LEN};

const VERSION: i64 = 2;
const CIPHER: &str = "aes-256";
/// Another name for [`CIPHER`], accepted on reading.
const CIPHER_ALIAS: &str = "std-aes-256";
const MODE: &str = "gcm";
const PADDING: &str = "none";
const KEM: &str = "x-wing";

/// Everything a recipient needs, besides the private key, to decrypt a hybrid
/// encrypted file.
///
/// The cipher, mode, padding and key encapsulation mechanism are fixed by the
/// profile, so they aren't fields here; they are checked on reading and written
/// as constants.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Metadata {
    /// The AES-256-GCM nonce.
    pub iv: [u8; NONCE_LEN],
    /// The AES-256-GCM authentication tag.
    pub tag: [u8; TAG_LEN],
    /// The X-Wing ciphertext that the recipient decapsulates into the AES key.
    pub kem_ciphertext: Ciphertext,
    /// The length of the original file.
    pub size: u64,
    /// The number of bytes at the start of the file left in the clear.
    pub header_length: u64,
    /// The number of bytes at the end of the file left in the clear.
    pub trailer_length: u64,
    /// The [`fingerprint`](super::fingerprint) of the recipient's public key, if
    /// the writer recorded it.
    pub recipient: Option<[u8; 32]>,
}

/// The JSON as written, with its own types: Go's `int64` numbers and the
/// optional fields that may be left out.
#[derive(Serialize, Deserialize)]
struct Raw {
    version: i64,
    cipher: String,
    mode: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    padding_scheme: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    iv: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tag: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    kem: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    kem_ciphertext: Option<String>,
    size: i64,
    header_length: i64,
    trailer_length: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    recipient: Option<String>,
}

impl Metadata {
    /// The largest metadata accepted, in bytes. Valid metadata is under 3 KiB.
    pub const MAX_LEN: usize = 16 * 1024;

    /// Parses and validates metadata.
    ///
    /// # Errors
    ///
    /// - [`MetadataError::TooLarge`] if `json` is over [`MAX_LEN`](Self::MAX_LEN)
    ///   bytes. It isn't parsed.
    /// - [`MetadataError::Json`] if `json` isn't a JSON object with the
    ///   documented fields and types, or a known field appears twice.
    /// - [`MetadataError::UnsupportedVersion`] if `version` isn't 2.
    /// - [`MetadataError::Unsupported`] if `cipher`, `mode`, `padding_scheme` or
    ///   `kem` names something other than the profile's.
    /// - [`MetadataError::Missing`] if `iv`, `tag`, `kem` or `kem_ciphertext` is
    ///   absent.
    /// - [`MetadataError::InvalidHex`] if a hex field has the wrong length or a
    ///   character that isn't a hex digit.
    /// - [`MetadataError::OutOfRange`] if a length is negative, the clear parts
    ///   are longer than `size`, or the encrypted part is longer than
    ///   [`MAX_PLAINTEXT_LEN`].
    pub fn parse(json: &[u8]) -> Result<Self, MetadataError> {
        if json.len() > Self::MAX_LEN {
            return Err(MetadataError::TooLarge {
                max: Self::MAX_LEN,
                actual: json.len() as u64,
            });
        }
        // Serde would also accept the fields as a positional JSON array.
        if json.trim_ascii_start().first() != Some(&b'{') {
            return Err(MetadataError::Json(
                <serde_json::Error as serde::de::Error>::custom("expected a JSON object"),
            ));
        }
        let raw: Raw = serde_json::from_slice(json)?;

        if raw.version != VERSION {
            return Err(MetadataError::UnsupportedVersion(raw.version));
        }
        if raw.cipher != CIPHER && raw.cipher != CIPHER_ALIAS {
            return Err(unsupported("cipher", raw.cipher));
        }
        if raw.mode != MODE {
            return Err(unsupported("mode", raw.mode));
        }
        if let Some(padding) = raw.padding_scheme {
            if padding != PADDING {
                return Err(unsupported("padding_scheme", padding));
            }
        }
        match raw.kem {
            Some(kem) if kem == KEM => {}
            Some(kem) => return Err(unsupported("kem", kem)),
            None => return Err(MetadataError::Missing("kem")),
        }

        let mut iv = [0u8; NONCE_LEN];
        decode_field("iv", raw.iv.as_deref(), &mut iv)?;
        let mut tag = [0u8; TAG_LEN];
        decode_field("tag", raw.tag.as_deref(), &mut tag)?;
        let mut kem_ciphertext = [0u8; CIPHERTEXT_SIZE];
        decode_field(
            "kem_ciphertext",
            raw.kem_ciphertext.as_deref(),
            &mut kem_ciphertext,
        )?;
        let recipient = match raw.recipient.as_deref() {
            Some(text) => {
                let mut recipient = [0u8; 32];
                decode_field("recipient", Some(text), &mut recipient)?;
                Some(recipient)
            }
            None => None,
        };

        let metadata = Metadata {
            iv,
            tag,
            kem_ciphertext: Ciphertext::from(kem_ciphertext),
            size: non_negative("size", raw.size)?,
            header_length: non_negative("header_length", raw.header_length)?,
            trailer_length: non_negative("trailer_length", raw.trailer_length)?,
            recipient,
        };
        metadata.validate()?;
        Ok(metadata)
    }

    /// Reads and validates a metadata file, checking its size before reading it.
    ///
    /// # Errors
    ///
    /// [`MetadataError::Io`] if the file can't be read, with a message that names
    /// the file, and otherwise the errors of [`parse`](Self::parse).
    pub fn load(path: &Path) -> Result<Self, MetadataError> {
        let with_path = |e: io::Error| io::Error::new(e.kind(), format!("{}: {e}", path.display()));
        let file = File::open(path).map_err(with_path)?;
        let len = file.metadata().map_err(with_path)?.len();
        if len > Self::MAX_LEN as u64 {
            return Err(MetadataError::TooLarge {
                max: Self::MAX_LEN,
                actual: len,
            });
        }
        // One byte more than the limit, so `parse` sees a file that grew meanwhile.
        let mut json = Vec::new();
        file.take(Self::MAX_LEN as u64 + 1)
            .read_to_end(&mut json)
            .map_err(with_path)?;
        Self::parse(&json)
    }

    /// Returns the metadata as JSON in the documented layout.
    ///
    /// # Errors
    ///
    /// [`MetadataError::OutOfRange`] if the clear parts are longer than `size`,
    /// the encrypted part is longer than [`MAX_PLAINTEXT_LEN`], or `size` doesn't
    /// fit in an `i64`.
    pub fn to_json(&self) -> Result<String, MetadataError> {
        self.validate()?;
        let size = i64::try_from(self.size).map_err(|_| MetadataError::OutOfRange("size"))?;
        // Both are at most `size`, checked by `validate`.
        let header_length = self.header_length as i64;
        let trailer_length = self.trailer_length as i64;

        let raw = Raw {
            version: VERSION,
            cipher: CIPHER.to_owned(),
            mode: MODE.to_owned(),
            padding_scheme: Some(PADDING.to_owned()),
            iv: Some(hex::encode(&self.iv)),
            tag: Some(hex::encode(&self.tag)),
            kem: Some(KEM.to_owned()),
            kem_ciphertext: Some(hex::encode(self.kem_ciphertext.as_bytes())),
            size,
            header_length,
            trailer_length,
            recipient: self.recipient.map(|r| hex::encode(&r)),
        };
        let mut json = serde_json::to_string_pretty(&raw)?;
        json.push('\n');
        Ok(json)
    }

    /// Returns the number of encrypted bytes: `size` minus both clear parts, or 0
    /// if they add up to more than `size`.
    pub fn encrypted_len(&self) -> u64 {
        self.size
            .saturating_sub(self.header_length.saturating_add(self.trailer_length))
    }

    /// Checks the lengths against each other. [`parse`](Self::parse),
    /// [`to_json`](Self::to_json) and [`decrypt`](super::decrypt) call it.
    pub(super) fn validate(&self) -> Result<(), MetadataError> {
        match self.header_length.checked_add(self.trailer_length) {
            Some(clear) if clear <= self.size => {}
            _ => return Err(MetadataError::OutOfRange("header_length + trailer_length")),
        }
        if self.encrypted_len() > MAX_PLAINTEXT_LEN {
            return Err(MetadataError::OutOfRange("the encrypted length"));
        }
        Ok(())
    }
}

fn unsupported(field: &'static str, value: String) -> MetadataError {
    MetadataError::Unsupported { field, value }
}

/// Decodes a required hex field into `out`.
fn decode_field(
    field: &'static str,
    text: Option<&str>,
    out: &mut [u8],
) -> Result<(), MetadataError> {
    let text = text.ok_or(MetadataError::Missing(field))?;
    hex::decode_into(text, out).map_err(|_| MetadataError::InvalidHex {
        field,
        expected_len: out.len(),
    })
}

fn non_negative(field: &'static str, value: i64) -> Result<u64, MetadataError> {
    u64::try_from(value).map_err(|_| MetadataError::OutOfRange(field))
}
