//! Hybrid encryption to a recipient's public key with the X-Wing profile: the
//! key files, the metadata file, and the encryption and decryption of the data.
//!
//! The profile is fixed. The X-Wing key encapsulation mechanism
//! (draft-connolly-cfrg-xwing-kem-11, X25519 combined with ML-KEM-768) gives a
//! 32-byte shared secret, which is the AES-256-GCM key as is, with no further key
//! derivation. The AAD is empty, and the tag covers only the ciphertext. The
//! formats are shared with an independent implementation, so they follow its
//! conventions: `key_file.rs` documents the key files and `metadata.rs` the JSON
//! metadata.
//!
//! [`encrypt`] encapsulates a fresh shared secret to the recipient's public key
//! and encrypts the data with it, and returns the [`Metadata`] that carries the
//! X-Wing ciphertext, the nonce and the tag. [`decrypt`] decapsulates the secret
//! with the private key and decrypts the data.
//!
//! Errors never contain key bytes or key file text.

pub mod errors;
mod file;
mod hex;
mod key_file;
mod metadata;

pub use file::{decrypt, default_metadata_path, encrypt};
pub use key_file::{
    fingerprint, load_private_key, load_public_key, save_private_key, save_public_key,
};
pub use metadata::Metadata;

#[cfg(test)]
mod tests;
