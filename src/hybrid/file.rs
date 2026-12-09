use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use x_wing::{DecapsulationKey, EncapsulationKey};

use super::errors::HybridError;
use super::key_file::fingerprint;
use super::metadata::Metadata;
use crate::ciphers::aes::Aes256Cipher;
use crate::ciphers::traits::KeyInit;
use crate::modes::gcm::NONCE_LEN;
use crate::modes::{GcmDecryptor, GcmEncryptor};
use crate::random::random_bytes;
use crate::stream::errors::StreamError;
use crate::stream::{decrypt_gcm_stream, encrypt_gcm_stream_detached};

/// Encrypts everything from `reader` into `writer` for the holder of the private
/// key that belongs to `recipient`, and returns the metadata to store next to it.
///
/// Each call encapsulates a fresh shared secret to `recipient` and draws a fresh
/// random nonce. The output is the ciphertext alone, as long as the input, with
/// no clear parts at either end. The tag, the nonce and the X-Wing ciphertext go
/// into the returned [`Metadata`], which also records the
/// [`fingerprint`](super::fingerprint) of `recipient`.
///
/// # Arguments
///
/// - `buf_size`: the memory to use for the data, as for
///   [`encrypt_gcm_stream`](crate::stream::encrypt_gcm_stream).
/// - `parallel`: whether GCM splits the work between the threads of the current
///   Rayon pool. The output is the same either way.
///
/// # Errors
///
/// - [`HybridError::Kem`] if encapsulation fails to get randomness.
/// - [`HybridError::Io`] if the nonce can't be drawn.
/// - [`HybridError::Stream`] if reading or writing fails, or the input is longer
///   than [`MAX_PLAINTEXT_LEN`](crate::modes::gcm::MAX_PLAINTEXT_LEN).
pub fn encrypt<R, W>(
    recipient: &EncapsulationKey,
    reader: &mut R,
    writer: &mut W,
    buf_size: usize,
    parallel: bool,
) -> Result<Metadata, HybridError>
where
    R: Read + ?Sized,
    W: Write + ?Sized,
{
    let (kem_ciphertext, shared) = recipient.encapsulate()?;
    let mut iv = [0u8; NONCE_LEN];
    iv.copy_from_slice(&random_bytes(NONCE_LEN)?);
    // The shared secret is the AES-256 key as is, and the AAD is empty.
    let encryptor =
        GcmEncryptor::new(Aes256Cipher::new(shared.as_bytes()), &iv, &[])?.parallel(parallel);
    drop(shared);

    let (counts, tag) = encrypt_gcm_stream_detached(encryptor, reader, writer, buf_size)?;
    Ok(Metadata {
        iv,
        tag,
        kem_ciphertext,
        size: counts.bytes_in,
        header_length: 0,
        trailer_length: 0,
        recipient: Some(fingerprint(recipient)),
    })
}

/// Decrypts a hybrid encrypted file from `reader` into `writer` with the
/// recipient's private key, and checks the tag at the end.
///
/// If `metadata` names a recipient, it is compared with the fingerprint of `key`
/// before anything is decrypted. Without that field a wrong key isn't recognised
/// as such: X-Wing then gives a different shared secret rather than an error, and
/// the tag check fails.
///
/// The first `header_length` and last `trailer_length` bytes are copied as they
/// are, and the bytes between them are decrypted.
///
/// **Plaintext reaches `writer` before the tag can be checked.** After an error
/// everything written must be discarded: write through
/// [`AtomicFile`](crate::stream::AtomicFile) and commit only on `Ok`.
///
/// # Arguments
///
/// As for [`encrypt`], with the `metadata` stored next to the file.
///
/// # Errors
///
/// - [`HybridError::Metadata`] if the clear parts are longer than `size`, or the
///   encrypted part is longer than
///   [`MAX_PLAINTEXT_LEN`](crate::modes::gcm::MAX_PLAINTEXT_LEN). Metadata from
///   [`Metadata::parse`] never is. Nothing is read or written.
/// - [`HybridError::WrongRecipient`] if `metadata` names a recipient other than
///   the owner of `key`. Nothing is read or written.
/// - [`HybridError::WrongLength`] if `reader` holds fewer or more bytes than the
///   `size` in `metadata`.
/// - [`HybridError::Stream`] with
///   [`ModeError::AuthenticationFailed`](crate::modes::errors::ModeError::AuthenticationFailed)
///   if the key, the nonce, the X-Wing ciphertext, the data or the tag is wrong,
///   or with an I/O error if reading or writing fails.
pub fn decrypt<R, W>(
    key: &DecapsulationKey,
    metadata: &Metadata,
    reader: &mut R,
    writer: &mut W,
    buf_size: usize,
    parallel: bool,
) -> Result<(), HybridError>
where
    R: Read + ?Sized,
    W: Write + ?Sized,
{
    metadata.validate()?;
    if let Some(file) = metadata.recipient {
        let own = fingerprint(key.encapsulation_key());
        if file != own {
            return Err(HybridError::WrongRecipient { file, key: own });
        }
    }
    let wrong_length = HybridError::WrongLength {
        expected: metadata.size,
    };

    let shared = key.decapsulate(&metadata.kem_ciphertext);
    let decryptor = GcmDecryptor::new(Aes256Cipher::new(shared.as_bytes()), &metadata.iv, &[])?
        .parallel(parallel);
    drop(shared);

    if copy_up_to(reader, writer, metadata.header_length)? != metadata.header_length {
        return Err(wrong_length);
    }

    // The tag is stored in the metadata, so it goes after the ciphertext here,
    // where the stream expects it.
    let mut sealed = Read::take(&mut *reader, metadata.encrypted_len()).chain(&metadata.tag[..]);
    let result = decrypt_gcm_stream(decryptor, &mut sealed, writer, buf_size);
    // Short data would otherwise show as a failed tag check.
    let short = sealed.get_ref().0.limit() > 0;
    if short && !matches!(result, Err(StreamError::Io(_))) {
        return Err(wrong_length);
    }
    result?;

    if copy_up_to(reader, writer, metadata.trailer_length)? != metadata.trailer_length {
        return Err(wrong_length);
    }
    if copy_up_to(reader, &mut io::sink(), 1)? != 0 {
        return Err(wrong_length);
    }
    writer.flush()?;
    Ok(())
}

/// Returns the metadata path used when none is given: `data` with `.metadata`
/// appended.
///
/// # Examples
///
/// ```
/// use std::path::{Path, PathBuf};
/// use oes::hybrid::default_metadata_path;
///
/// assert_eq!(
///     default_metadata_path(Path::new("out/a.png.enc")),
///     PathBuf::from("out/a.png.enc.metadata")
/// );
/// ```
pub fn default_metadata_path(data: &Path) -> PathBuf {
    let mut name = data.as_os_str().to_owned();
    name.push(".metadata");
    PathBuf::from(name)
}

/// Copies at most `len` bytes and returns how many there were.
fn copy_up_to<R, W>(reader: &mut R, writer: &mut W, len: u64) -> io::Result<u64>
where
    R: Read + ?Sized,
    W: Write + ?Sized,
{
    io::copy(&mut Read::take(&mut *reader, len), writer)
}
