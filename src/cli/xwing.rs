//! The `xwing` commands: key pairs, fingerprints, and encryption of files for a
//! recipient's public key.

use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Instant;

use oes::hybrid::{
    Metadata, decrypt, default_metadata_path, encrypt, fingerprint, load_private_key,
    load_public_key, save_private_key, save_public_key,
};
use oes::stream::AtomicFile;
use x_wing::DecapsulationKey;

use super::args::{
    XwingCommand, XwingDecryptArgs, XwingEncryptArgs, XwingFingerprintArgs, XwingKeygenArgs,
};
use super::commands::{
    CliResult, file_with_size, mib, print_table, seconds, throughput, with_path,
};
use super::memory::peak_heap_bytes;

const PROFILE: &str = "X-Wing + AES-256-GCM";

/// Runs one `xwing` command.
pub(super) fn xwing(command: &XwingCommand, threads: u16) -> CliResult<()> {
    match command {
        XwingCommand::Keygen(args) => keygen(args),
        XwingCommand::Fingerprint(args) => print_fingerprint(args),
        XwingCommand::Encrypt(args) => encrypt_file(args, threads),
        XwingCommand::Decrypt(args) => decrypt_file(args, threads),
    }
}

fn keygen(args: &XwingKeygenArgs) -> CliResult<()> {
    let private_path = with_extension(&args.output, "key");
    let public_path = with_extension(&args.output, "pub");
    // Checked before writing either, so a refusal never leaves only one of them.
    if !args.force {
        for path in [&private_path, &public_path] {
            if path.exists() {
                return Err(format!(
                    "{} already exists (use --force to replace it)",
                    path.display()
                )
                .into());
            }
        }
    }

    let key = DecapsulationKey::generate()?;
    // The public key goes first: if the private key then fails to save, an old
    // private key under the same name is still there, and nothing encrypted for
    // it is lost.
    save_public_key(key.encapsulation_key(), &public_path, args.force)?;
    save_private_key(&key, &private_path, args.force)?;
    print_table(
        "xwing keygen",
        &[
            ("Private key", private_path.display().to_string()),
            ("Public key", public_path.display().to_string()),
            ("Fingerprint", hex(&fingerprint(key.encapsulation_key()))),
        ],
    );
    Ok(())
}

fn print_fingerprint(args: &XwingFingerprintArgs) -> CliResult<()> {
    let key = load_public_key(&args.key)?;
    println!("{}", hex(&fingerprint(&key)));
    Ok(())
}

fn encrypt_file(args: &XwingEncryptArgs, threads: u16) -> CliResult<()> {
    let started = Instant::now();
    let buffer_size = args.buffer_size as usize;
    let meta_path = default_metadata_path(&args.output);
    let recipient = load_public_key(&args.recipient)?;

    let mut input = File::open(&args.input).map_err(|e| with_path(&args.input, e))?;
    let original_len = input.metadata()?.len();
    let mut output = AtomicFile::create(&args.output, args.force)?;
    let metadata = encrypt(
        &recipient,
        &mut input,
        &mut output,
        buffer_size,
        threads > 1,
    )?;
    if metadata.size != original_len {
        return Err(format!(
            "{} changed while it was being encrypted",
            args.input.display()
        )
        .into());
    }
    let mut meta_file = AtomicFile::create(&meta_path, args.force)?;
    meta_file.write_all(metadata.to_json()?.as_bytes())?;
    output.commit()?;
    meta_file.commit()?;
    let elapsed = started.elapsed();

    print_table(
        "xwing encrypt",
        &[
            (
                "Input",
                format!("{} ({original_len} bytes)", args.input.display()),
            ),
            ("Output", file_with_size(&args.output)?),
            ("Metadata", file_with_size(&meta_path)?),
            ("Recipient", hex(&fingerprint(&recipient))),
            ("Cipher", PROFILE.to_string()),
            ("Buffer", format!("{buffer_size} bytes")),
            ("Threads", threads.to_string()),
            ("Time", seconds(elapsed)),
            ("Throughput", throughput(original_len, elapsed)),
            ("Peak heap", mib(peak_heap_bytes() as u64)),
        ],
    );
    Ok(())
}

fn decrypt_file(args: &XwingDecryptArgs, threads: u16) -> CliResult<()> {
    let started = Instant::now();
    let buffer_size = args.buffer_size as usize;
    let meta_path = default_metadata_path(&args.input);
    let metadata = Metadata::load(&meta_path)?;

    let mut input = File::open(&args.input).map_err(|e| with_path(&args.input, e))?;
    let len = input.metadata()?.len();
    if len != metadata.size {
        return Err(format!(
            "{} holds {len} bytes, but its metadata records {} (truncated or wrong file)",
            args.input.display(),
            metadata.size
        )
        .into());
    }
    let key = load_private_key(&args.key)?;

    let mut output = AtomicFile::create(&args.output, args.force)?;
    decrypt(
        &key,
        &metadata,
        &mut input,
        &mut output,
        buffer_size,
        threads > 1,
    )?;
    output.commit()?;
    let elapsed = started.elapsed();

    print_table(
        "xwing decrypt",
        &[
            ("Input", file_with_size(&args.input)?),
            ("Metadata", meta_path.display().to_string()),
            ("Output", file_with_size(&args.output)?),
            ("Cipher", PROFILE.to_string()),
            ("Buffer", format!("{buffer_size} bytes")),
            ("Threads", threads.to_string()),
            ("Time", seconds(elapsed)),
            ("Throughput", throughput(metadata.size, elapsed)),
            ("Peak heap", mib(peak_heap_bytes() as u64)),
        ],
    );
    Ok(())
}

/// Returns `name` with `.extension` appended, keeping any dots already in it.
fn with_extension(name: &Path, extension: &str) -> PathBuf {
    let mut path = name.as_os_str().to_owned();
    path.push(".");
    path.push(extension);
    PathBuf::from(path)
}

/// Returns a fingerprint as lowercase hex.
fn hex(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
