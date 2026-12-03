//! Checks that an X-Wing shared secret keys AES-256-GCM: the sender's secret
//! encrypts, and the secret the recipient decapsulates decrypts and authenticates.
//!
//! Runs only with the `xwing` feature. Key generation and encapsulation draw their
//! own randomness, so the test checks the round trip rather than a known answer.

#![cfg(feature = "xwing")]

use oes::ciphers::aes::Aes256Cipher;
use oes::ciphers::traits::KeyInit;
use oes::modes::{GcmDecryptor, GcmEncryptor};
use x_wing::DecapsulationKey;

/// A fixed 12-byte nonce. Each test key is fresh, so the nonce is never reused with it.
const NONCE: [u8; 12] = [0x0B; 12];

#[test]
fn xwing_shared_secret_keys_aes_256_gcm() {
    let dk = DecapsulationKey::generate().unwrap();
    let (ct, ss_sender) = dk.encapsulation_key().encapsulate().unwrap();

    // 37 bytes: two whole blocks and a partial one.
    let plaintext: Vec<u8> = (0..37).collect();
    let mut data = plaintext.clone();
    let mut enc = GcmEncryptor::new(Aes256Cipher::new(ss_sender.as_bytes()), &NONCE, &[]).unwrap();
    enc.update(&mut data).unwrap();
    let tag = enc.finish();
    assert_ne!(data, plaintext);

    let ss_recipient = dk.decapsulate(&ct);
    let mut dec =
        GcmDecryptor::new(Aes256Cipher::new(ss_recipient.as_bytes()), &NONCE, &[]).unwrap();
    dec.update(&mut data).unwrap();
    assert_eq!(dec.verify(&tag), Ok(()));
    assert_eq!(data, plaintext);
}
