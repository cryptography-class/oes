use std::io::Cursor;

use x_wing::{Ciphertext, DecapsulationKey};

use crate::hybrid::errors::{HybridError, MetadataError};
use crate::hybrid::{Metadata, decrypt, encrypt, fingerprint};
use crate::modes::errors::ModeError;
use crate::stream::errors::StreamError;

/// A small buffer, so that a few hundred bytes take several rounds.
const BUF_SIZE: usize = 64;

// A known answer: a 135-byte file encrypted with a throwaway key pair. The
// private key protects nothing else.
const SAMPLE_SEED: &str = "5a9d1fbf4f3b71c859b8f5eec091f3ded6047f32c1fb6caf5242c200b9dbb766";
const SAMPLE_IV: &str = "f336e49f6dcaed8529274798";
const SAMPLE_TAG: &str = "883b5b0e566f68afbb8bf5b72cfbd0ea";
const SAMPLE_KEM_CIPHERTEXT: &str = concat!(
    "5152811474157a91b7319ca21640e1968d0a3b0582329f8b5d3b9c55ba4e5ac5",
    "c1b7329e3c1c6a7602717c2053e2ec595a5ce9142a3f2c80ae60491550a5c8fb",
    "a223f6376dc765e2446ae4e0b044742888ba11ae57fb3ba712feaa86c894be9a",
    "92f6b44b349930d2f3d02f5fcc971856a880770d8801d6814ff3524fe3ed829e",
    "be79cfdab9b631678108156a93f4628a93a9c414c43121c0176b972570066f8b",
    "4b6ad450249554b8b5403f5116c8d60ed55d899a907d8d42014fd2fd33f0f861",
    "f33986d29716161658feb4a8fe3fab9909f3c45663c6f3679f4207e56b867460",
    "047928e2ecb6d66771e56d848c1a62fb06e1ac86ba3aba7477478cdef2a611f6",
    "54739cc3595ca209029a497569a6c381a0215601b49890b0a349d3cd550defa0",
    "1cbdb73b019b46248dad036c1c5d80d7df0af3ba9f95053c61d2ba101df96edf",
    "a1d8151fbdd389958d7e8022806f8d28ed6acac814a32ba32b0039ceaf47c814",
    "f03f52963b54384bf5d6cf18c476f9df82b26fa13e8ff35dee2cc117178bb919",
    "43a9499fbbae6fb6452395c2ace9d22ac1a095695f5d86a517bfe79e7572dce7",
    "a49191e6f72b5704843882dbbee49504e3f2ff2ea85a3e77a5d3fc29238a9e90",
    "cbaa6892f9c969b21b4cc2b0418fd90b6f22279d95cd84dd3831dd1478a16b6a",
    "47f6044af378a253b94e212ff5e05bbf4f5fe3ebf8a43951e770cc6c5ad313e1",
    "5e54dd51e6aa86e09f9ee31cbde6685bbd464dcaf3591f10b13448a2db4e14db",
    "f013713295e7c527f6745cbbc7c70c71b31832a8f3b82e6ae75391112fad25ec",
    "ca523cd96036c96f9af4acec11358003051d4f306cd99ad50f44bffedeff712f",
    "43a5633efcf405af5b7e6aa70265cd9a4ef9bf0087dd3283ad7db2c695118e85",
    "1ab24988a444f61953a39c65471f8e3ce65237cb3dc10d72ca4b47244065827b",
    "7827fd7f7c7b2771713427c810ceba8eb5a48e82edcbe280ea1ab8b3b8854667",
    "36831c5857aa300d161edd7dd125128b2549885b6144ec34faf95fe8386d3cd8",
    "59b58674fc03899eccee48370e9474c927f4c10f66f7203674b7e0b18b3b4fc3",
    "71ae9e55051b2e58390577ce0a84177960c47d4b90919f5dfdead9103dc9afcd",
    "5895cdadcec89ce877c70a23b7a35d387d0c10000a7f574369af82868606afc6",
    "58f780ceab6d5c3de71970bbfad87fed2fd400e51891b9d81b9981bb4e4ddaa5",
    "c695114fb91a7b13a9b68458d4f53b5a531e65196f76390e231a4afefdcc2a4c",
    "73505b30bad5d32a0cc9815e024eb8290b6d00d28edc4341b756a4e747a0c25e",
    "e5ec1f54517838098307e586b7e7cf65873d65bf2edc33adea811da70a4bc610",
    "9020cd1934207e7c56d3230c434e36f2351c80a7ad84f05c8c92189266efeb7e",
    "5aacf5f74fc0fa397e76de35b04f4a5b4e7a2ff6681850cc6d4535edbbf43125",
    "3160fdf01780977a626375202fa3b56b6a0de3b7eee657b056784fcc78502db3",
    "6d120dc6e0ab86e8e91dcc07ecb3fafd2cd8202d60a57fc25ac2124dec1e3336",
    "32683273ab9b6159a704dcf51b467ba7d3588fe2ec5860438f9bcee5f8b3be1e",
);
const SAMPLE_CIPHERTEXT: &str = concat!(
    "3a473951e25deba4c605dba9a3a81d429debbdc20366cb96a4d59808f793e946",
    "984bef2fe514bf311a2d47fd687d9a44132c8aa9301e283b90f7044614506b9c",
    "2495cef584dc305aa721ca5ec92f01a854a76692fcb05d6f5eb1f34a270222bb",
    "f8aedec00c20d66be5e98b852fec1ced0b6e0a7e63d7b6161d5444941b22fd4a",
    "b0dc6d702768c4",
);
const SAMPLE_PLAINTEXT: &[u8] = b"Hello this beautiful Golang World!\r\n\
I love this beautiful Golang World!\r\n\
The Go Programming Language\r\n\
The strange blue creature is cute";

/// Returns the bytes of `text`, which must be valid hex. Written independently
/// of the code under test.
fn from_hex<const N: usize>(text: &str) -> [u8; N] {
    assert_eq!(text.len(), 2 * N);
    std::array::from_fn(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
}

/// A fixed private key: the seed `byte` repeated.
fn key(byte: u8) -> DecapsulationKey {
    DecapsulationKey::from_seed([byte; 32])
}

/// Returns `len` bytes counting up from 1, wrapping.
fn sample(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i + 1) as u8).collect()
}

/// Encrypts `data` for the owner of `key`.
fn sealed(key: &DecapsulationKey, data: &[u8]) -> (Metadata, Vec<u8>) {
    let mut out = Vec::new();
    let metadata = encrypt(
        key.encapsulation_key(),
        &mut Cursor::new(data),
        &mut out,
        BUF_SIZE,
        false,
    )
    .unwrap();
    (metadata, out)
}

fn opened(
    key: &DecapsulationKey,
    metadata: &Metadata,
    data: &[u8],
) -> Result<Vec<u8>, HybridError> {
    let mut out = Vec::new();
    decrypt(
        key,
        metadata,
        &mut Cursor::new(data),
        &mut out,
        BUF_SIZE,
        false,
    )?;
    Ok(out)
}

fn authentication_failed(result: &Result<Vec<u8>, HybridError>) -> bool {
    matches!(
        result,
        Err(HybridError::Stream(StreamError::Mode(
            ModeError::AuthenticationFailed
        )))
    )
}

// ---- encrypt ----

#[test]
fn encrypt_round_trips_across_lengths() {
    let key = key(1);
    for len in [0, 1, 16, 37, 3 * BUF_SIZE + 5] {
        let data = sample(len);
        let (metadata, sealed) = sealed(&key, &data);

        assert_eq!(sealed.len(), len, "len {len}");
        if len > 0 {
            assert_ne!(sealed, data, "len {len}");
        }
        assert_eq!(metadata.size, len as u64, "len {len}");
        assert_eq!(metadata.header_length, 0, "len {len}");
        assert_eq!(metadata.trailer_length, 0, "len {len}");
        assert_eq!(opened(&key, &metadata, &sealed).unwrap(), data, "len {len}");
    }
}

#[test]
fn encrypt_draws_fresh_randomness_each_time() {
    let key = key(1);
    let data = sample(37);
    let (first, first_data) = sealed(&key, &data);
    let (second, second_data) = sealed(&key, &data);

    assert_ne!(first.iv, second.iv);
    assert_ne!(first.kem_ciphertext, second.kem_ciphertext);
    assert_ne!(first_data, second_data);
}

#[test]
fn encrypt_records_the_recipient_fingerprint() {
    let key = key(1);
    let (metadata, _) = sealed(&key, b"data");
    assert_eq!(
        metadata.recipient,
        Some(fingerprint(key.encapsulation_key()))
    );
}

// ---- decrypt ----

#[test]
fn decrypt_known_answer() {
    let metadata = Metadata {
        iv: from_hex(SAMPLE_IV),
        tag: from_hex(SAMPLE_TAG),
        kem_ciphertext: Ciphertext::from(from_hex::<1120>(SAMPLE_KEM_CIPHERTEXT)),
        size: 135,
        header_length: 0,
        trailer_length: 0,
        recipient: None,
    };
    let key = DecapsulationKey::from_seed(from_hex(SAMPLE_SEED));
    let data: [u8; 135] = from_hex(SAMPLE_CIPHERTEXT);

    assert_eq!(opened(&key, &metadata, &data).unwrap(), SAMPLE_PLAINTEXT);
}

#[test]
fn decrypt_refuses_a_key_for_another_recipient() {
    let (sender_side, other) = (key(1), key(2));
    let (metadata, data) = sealed(&sender_side, b"for key 1 only");

    let result = opened(&other, &metadata, &data);
    let expected = (
        fingerprint(sender_side.encapsulation_key()),
        fingerprint(other.encapsulation_key()),
    );
    assert!(
        matches!(result, Err(HybridError::WrongRecipient { file, key }) if (file, key) == expected),
        "{result:?}"
    );
}

#[test]
fn decrypt_without_recipient_field_fails_authentication_with_a_wrong_key() {
    let (mut metadata, data) = sealed(&key(1), b"for key 1 only");
    metadata.recipient = None;

    let result = opened(&key(2), &metadata, &data);
    assert!(authentication_failed(&result), "{result:?}");
}

#[test]
fn decrypt_fails_authentication_after_any_change() {
    let key = key(1);
    let (metadata, data) = sealed(&key, &sample(37));

    let mut changed_data = data.clone();
    changed_data[36] ^= 1;
    let mut changed_iv = metadata.clone();
    changed_iv.iv[0] ^= 1;
    let mut changed_tag = metadata.clone();
    changed_tag.tag[15] ^= 1;
    let mut changed_kem = metadata.clone();
    let mut kem_bytes = *metadata.kem_ciphertext.as_bytes();
    kem_bytes[0] ^= 1;
    changed_kem.kem_ciphertext = Ciphertext::from(kem_bytes);

    let cases = [
        ("data", &metadata, &changed_data),
        ("iv", &changed_iv, &data),
        ("tag", &changed_tag, &data),
        ("kem_ciphertext", &changed_kem, &data),
    ];
    for (what, metadata, data) in cases {
        let result = opened(&key, metadata, data);
        assert!(authentication_failed(&result), "{what}: {result:?}");
    }
}

#[test]
fn decrypt_copies_clear_header_and_trailer() {
    let key = key(1);
    let (mut metadata, sealed) = sealed(&key, b"secret middle");
    metadata.header_length = 3;
    metadata.trailer_length = 4;
    metadata.size += 7;
    let data = [b"abc".as_slice(), &sealed, b"wxyz"].concat();

    assert_eq!(
        opened(&key, &metadata, &data).unwrap(),
        b"abcsecret middlewxyz"
    );
}

#[test]
fn decrypt_refuses_truncated_or_extra_data() {
    let key = key(1);
    let (mut metadata, sealed) = sealed(&key, b"secret middle");
    metadata.header_length = 3;
    metadata.trailer_length = 4;
    metadata.size += 7;
    let data = [b"abc".as_slice(), &sealed, b"wxyz"].concat();
    let wrong_length = |result: &Result<Vec<u8>, HybridError>| {
        matches!(result, Err(HybridError::WrongLength { expected: 20 }))
    };

    // Cut inside the header, the ciphertext and the trailer.
    for len in 0..data.len() {
        let result = opened(&key, &metadata, &data[..len]);
        assert!(wrong_length(&result), "len {len}: {result:?}");
    }
    let longer = [data.as_slice(), &[0]].concat();
    let result = opened(&key, &metadata, &longer);
    assert!(wrong_length(&result), "extended: {result:?}");
}

#[test]
fn decrypt_refuses_clear_parts_longer_than_size_without_output() {
    let key = key(1);
    let (mut metadata, _) = sealed(&key, b"");
    metadata.header_length = 1;

    let mut out = Vec::new();
    let result = decrypt(
        &key,
        &metadata,
        &mut Cursor::new(b"x"),
        &mut out,
        BUF_SIZE,
        false,
    );
    assert!(
        matches!(
            result,
            Err(HybridError::Metadata(MetadataError::OutOfRange(_)))
        ),
        "{result:?}"
    );
    assert!(out.is_empty());
}
