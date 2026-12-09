use std::fmt;
use std::io;

use super::hex;
use crate::modes::errors::ModeError;
use crate::stream::errors::StreamError;

/// The ways reading or writing an X-Wing key file can fail. None of them holds
/// key bytes or key file text, so they are safe to print.
#[derive(Debug)]
pub enum KeyFileError {
    /// Reading or writing failed. When loading, the message names the file.
    Io(io::Error),
    /// The file is larger than any valid key file, so it wasn't read.
    TooLarge { max: usize, actual: u64 },
    /// The text isn't UTF-8, or its first or last non-blank line isn't the
    /// `BEGIN` or `END` line with the expected label.
    Malformed { label: &'static str },
    /// A character in the body isn't a hex digit. `line` and `column` count
    /// from 1, the column in bytes.
    InvalidHex { line: usize, column: usize },
    /// The body has the wrong number of hex digits for the key.
    InvalidLength { expected: usize, actual: usize },
    /// The bytes aren't a valid key, such as a public key that fails the
    /// FIPS 203 modulus check.
    Key(x_wing::Error),
}

impl fmt::Display for KeyFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "key file error: {e}"),
            Self::TooLarge { max, actual } => write!(
                f,
                "not a key file: {actual} bytes, while key files are at most {max}"
            ),
            Self::Malformed { label } => write!(
                f,
                "not a {label} file: expected the text between \
                 -----BEGIN {label}----- and -----END {label}----- lines"
            ),
            Self::InvalidHex { line, column } => write!(
                f,
                "invalid key file: line {line}, column {column} isn't a hex digit"
            ),
            Self::InvalidLength { expected, actual } => write!(
                f,
                "invalid key file: the body has {actual} hex digits, expected {expected}"
            ),
            Self::Key(e) => write!(f, "invalid key: {e}"),
        }
    }
}

impl std::error::Error for KeyFileError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Key(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for KeyFileError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// The ways reading or writing hybrid file metadata can fail. Metadata holds no
/// secrets, so the values in these errors are safe to print.
#[derive(Debug)]
pub enum MetadataError {
    /// Reading the metadata file failed. The message names the file.
    Io(io::Error),
    /// The metadata is larger than [`Metadata::MAX_LEN`](super::Metadata::MAX_LEN),
    /// so it wasn't parsed.
    TooLarge { max: usize, actual: u64 },
    /// The text isn't a valid JSON object, a field has the wrong JSON type, or a
    /// known field appears twice.
    Json(serde_json::Error),
    /// The `version` field isn't 2.
    UnsupportedVersion(i64),
    /// A field names a cipher, mode, padding or key encapsulation mechanism
    /// other than the profile's.
    Unsupported { field: &'static str, value: String },
    /// A field the profile needs is absent.
    Missing(&'static str),
    /// A hex field has the wrong length or a character that isn't a hex digit.
    /// `expected_len` is its length in bytes.
    InvalidHex {
        field: &'static str,
        expected_len: usize,
    },
    /// A length is negative, too large, or doesn't fit with the others.
    OutOfRange(&'static str),
}

impl fmt::Display for MetadataError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "metadata file error: {e}"),
            Self::TooLarge { max, actual } => write!(
                f,
                "not a metadata file: {actual} bytes, while metadata is at most {max}"
            ),
            Self::Json(e) => write!(f, "invalid metadata: {e}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported metadata version {v}"),
            Self::Unsupported { field, value } => {
                write!(f, "unsupported {field} {value:?} in metadata")
            }
            Self::Missing(field) => write!(f, "metadata has no {field} field"),
            Self::InvalidHex {
                field,
                expected_len,
            } => write!(
                f,
                "invalid {field} in metadata: expected {expected_len} bytes as hex"
            ),
            Self::OutOfRange(what) => write!(f, "invalid metadata: {what} is out of range"),
        }
    }
}

impl std::error::Error for MetadataError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Json(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for MetadataError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<serde_json::Error> for MetadataError {
    fn from(e: serde_json::Error) -> Self {
        Self::Json(e)
    }
}

/// The ways hybrid encryption or decryption can fail. None of them holds key
/// bytes or the shared secret, so they are safe to print.
#[derive(Debug)]
pub enum HybridError {
    /// Reading or writing failed, or the nonce couldn't be drawn.
    Io(io::Error),
    /// X-Wing encapsulation failed to get randomness.
    Kem(x_wing::Error),
    /// The GCM mode refused its parameters.
    Mode(ModeError),
    /// The metadata lengths don't fit together.
    Metadata(MetadataError),
    /// Streaming the data failed: an I/O error, a message too long for GCM, or a
    /// failed tag check.
    Stream(StreamError),
    /// The metadata names a recipient other than the owner of the private key.
    /// Both values are public key fingerprints.
    WrongRecipient { file: [u8; 32], key: [u8; 32] },
    /// The encrypted file doesn't hold the number of bytes the metadata records.
    WrongLength { expected: u64 },
}

impl fmt::Display for HybridError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "{e}"),
            Self::Kem(e) => write!(f, "key encapsulation failed: {e}"),
            Self::Mode(e) => write!(f, "{e}"),
            Self::Metadata(e) => write!(f, "{e}"),
            Self::Stream(e) => write!(f, "{e}"),
            Self::WrongRecipient { file, key } => write!(
                f,
                "the file was encrypted for the public key with fingerprint {}, \
                 but the private key belongs to {}",
                hex::encode(file),
                hex::encode(key)
            ),
            Self::WrongLength { expected } => write!(
                f,
                "the encrypted file doesn't hold the {expected} bytes the metadata \
                 records (truncated or extended file)"
            ),
        }
    }
}

impl std::error::Error for HybridError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Kem(e) => Some(e),
            Self::Mode(e) => Some(e),
            Self::Metadata(e) => Some(e),
            Self::Stream(e) => Some(e),
            Self::WrongRecipient { .. } | Self::WrongLength { .. } => None,
        }
    }
}

impl From<io::Error> for HybridError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<x_wing::Error> for HybridError {
    fn from(e: x_wing::Error) -> Self {
        Self::Kem(e)
    }
}

impl From<ModeError> for HybridError {
    fn from(e: ModeError) -> Self {
        Self::Mode(e)
    }
}

impl From<MetadataError> for HybridError {
    fn from(e: MetadataError) -> Self {
        Self::Metadata(e)
    }
}

impl From<StreamError> for HybridError {
    fn from(e: StreamError) -> Self {
        Self::Stream(e)
    }
}
