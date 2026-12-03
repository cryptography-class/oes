//! Hybrid encryption to a recipient's public key: the key files and the metadata
//! file of the X-Wing profile.
//!
//! The profile is fixed. The X-Wing key encapsulation mechanism
//! (draft-connolly-cfrg-xwing-kem-11, X25519 combined with ML-KEM-768) gives a
//! 32-byte shared secret, which is the AES-256-GCM key as is, with no further key
//! derivation. The AAD is empty, and the tag covers only the ciphertext. The
//! formats are shared with an independent implementation, so they follow its
//! conventions: `key_file.rs` documents the key files and `metadata.rs` the JSON
//! metadata.
//!
//! Errors never contain key bytes or key file text.

pub mod errors;
mod hex;
mod key_file;
mod metadata;

pub use key_file::{
    fingerprint, load_private_key, load_public_key, save_private_key, save_public_key,
};
pub use metadata::Metadata;

#[cfg(test)]
mod tests;
