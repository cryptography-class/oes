mod file;
mod hex;
mod key_file;
mod metadata;

/// Returns `bytes` as lowercase hex, written independently of the code under test.
fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
