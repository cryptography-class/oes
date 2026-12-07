use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use oes::container::{Algorithm, Mode};
use oes::padding::{Fill, Padding};
use oes::stream::{DEFAULT_BUFFER_SIZE, MAX_BUFFER_SIZE};

/// Encrypts and decrypts files with from-scratch block ciphers.
///
/// This is an educational program. DES and ECB are broken and must not be used
/// to protect real data.
#[derive(Parser)]
#[command(name = "oes", version)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
    /// Number of threads, accepted before or after the command name.
    ///
    /// Used by ECB, CBC decryption, CTR and the counter step of GCM. CBC
    /// encryption and GCM authentication always use one.
    #[arg(long, global = true, default_value_t = 1,
          value_parser = clap::value_parser!(u16).range(1..=256))]
    pub threads: u16,
}

#[derive(Subcommand)]
pub enum Command {
    /// Generate a random key and save it to a binary file.
    Keygen(KeygenArgs),
    /// Encrypt a file into a container.
    Encrypt(EncryptArgs),
    /// Restore the original file from a container.
    Decrypt(DecryptArgs),
    /// Encrypt only the pixels of a PNG or BMP image into a viewable image.
    PixelEncrypt(PixelEncryptArgs),
    /// Restore the pixels of an image encrypted by pixel-encrypt.
    PixelDecrypt(PixelDecryptArgs),
    /// Encrypt files for a recipient's X-Wing public key (X-Wing + AES-256-GCM).
    #[cfg(feature = "xwing")]
    Xwing(XwingArgs),
}

/// Options of the `keygen` command.
#[derive(Args)]
pub struct KeygenArgs {
    /// Algorithm the key is for.
    #[arg(short, long, value_enum, default_value = "des")]
    pub algorithm: AlgorithmArg,
    /// Key file to create.
    #[arg(short, long)]
    pub output: PathBuf,
    /// Replace the output file if it exists.
    #[arg(long)]
    pub force: bool,
}

/// Options of the `encrypt` command.
#[derive(Args)]
pub struct EncryptArgs {
    /// File to encrypt.
    #[arg(short, long)]
    pub input: PathBuf,
    /// Container file to create.
    #[arg(short, long)]
    pub output: PathBuf,
    /// Binary key file, as created by keygen.
    #[arg(short, long)]
    pub key: PathBuf,
    /// Encryption algorithm.
    #[arg(short, long, value_enum, default_value = "des")]
    pub algorithm: AlgorithmArg,
    /// Mode of operation.
    #[arg(short, long, value_enum)]
    pub mode: ModeArg,
    /// Padding scheme for ECB and CBC [default: pkcs7]. Not allowed with CTR or GCM.
    #[arg(short, long, value_enum)]
    pub padding: Option<PaddingArg>,
    /// Size of the read and write buffer, in bytes.
    #[arg(long, default_value_t = DEFAULT_BUFFER_SIZE as u64,
          value_parser = clap::value_parser!(u64).range(1..=MAX_BUFFER_SIZE as u64))]
    pub buffer_size: u64,
    /// After encrypting, decrypt the result and compare it with the input.
    #[arg(long)]
    pub verify: bool,
    /// Replace the output file if it exists.
    #[arg(long)]
    pub force: bool,
}

/// Options of the `decrypt` command.
#[derive(Args)]
pub struct DecryptArgs {
    /// Container file to decrypt.
    #[arg(short, long)]
    pub input: PathBuf,
    /// File to restore.
    #[arg(short, long)]
    pub output: PathBuf,
    /// Binary key file used to encrypt.
    #[arg(short, long)]
    pub key: PathBuf,
    /// Size of the read and write buffer, in bytes.
    #[arg(long, default_value_t = DEFAULT_BUFFER_SIZE as u64,
          value_parser = clap::value_parser!(u64).range(1..=MAX_BUFFER_SIZE as u64))]
    pub buffer_size: u64,
    /// Replace the output file if it exists.
    #[arg(long)]
    pub force: bool,
}

/// Options of the `pixel-encrypt` command.
#[derive(Args)]
pub struct PixelEncryptArgs {
    /// Image to encrypt, PNG or BMP.
    #[arg(short, long)]
    pub input: PathBuf,
    /// Encrypted image to create, ending in .png or .bmp.
    #[arg(short, long)]
    pub output: PathBuf,
    /// Metadata file to create [default: the output path plus .pixmeta].
    #[arg(long)]
    pub meta: Option<PathBuf>,
    /// Binary key file, as created by keygen.
    #[arg(short, long)]
    pub key: PathBuf,
    /// Encryption algorithm.
    #[arg(short, long, value_enum, default_value = "des")]
    pub algorithm: AlgorithmArg,
    /// Mode of operation.
    #[arg(short, long, value_enum)]
    pub mode: ModeArg,
    /// Padding scheme for the last partial block in ECB and CBC [default: pkcs7].
    /// Not allowed with CTR or GCM.
    #[arg(short, long, value_enum)]
    pub padding: Option<PaddingArg>,
    /// Replace the output files if they exist.
    #[arg(long)]
    pub force: bool,
}

/// Options of the `pixel-decrypt` command.
#[derive(Args)]
pub struct PixelDecryptArgs {
    /// Encrypted image.
    #[arg(short, long)]
    pub input: PathBuf,
    /// Image to restore, ending in .png or .bmp.
    #[arg(short, long)]
    pub output: PathBuf,
    /// Metadata file [default: the input path plus .pixmeta].
    #[arg(long)]
    pub meta: Option<PathBuf>,
    /// Binary key file used to encrypt.
    #[arg(short, long)]
    pub key: PathBuf,
    /// Replace the output file if it exists.
    #[arg(long)]
    pub force: bool,
}

/// Options of the `xwing` command group.
#[cfg(feature = "xwing")]
#[derive(Args)]
pub struct XwingArgs {
    #[command(subcommand)]
    pub command: XwingCommand,
}

/// The commands of `xwing`.
#[cfg(feature = "xwing")]
#[derive(Subcommand)]
pub enum XwingCommand {
    /// Generate a key pair: a private key file and a public key file.
    Keygen(XwingKeygenArgs),
    /// Print the SHA-256 fingerprint of a public key, to compare with its owner.
    Fingerprint(XwingFingerprintArgs),
    /// Encrypt a file for the owner of a public key.
    Encrypt(XwingEncryptArgs),
    /// Restore a file encrypted for your public key.
    Decrypt(XwingDecryptArgs),
}

/// Options of `xwing keygen`.
#[cfg(feature = "xwing")]
#[derive(Args)]
pub struct XwingKeygenArgs {
    /// Name of the key pair: creates NAME.key (private) and NAME.pub (public).
    #[arg(short, long, value_name = "NAME")]
    pub output: PathBuf,
    /// Replace the key files if they exist.
    #[arg(long)]
    pub force: bool,
}

/// Options of `xwing fingerprint`.
#[cfg(feature = "xwing")]
#[derive(Args)]
pub struct XwingFingerprintArgs {
    /// Public key file.
    #[arg(short, long)]
    pub key: PathBuf,
}

/// Options of `xwing encrypt`.
#[cfg(feature = "xwing")]
#[derive(Args)]
pub struct XwingEncryptArgs {
    /// File to encrypt.
    #[arg(short, long)]
    pub input: PathBuf,
    /// Encrypted file to create.
    #[arg(short, long)]
    pub output: PathBuf,
    /// The recipient's public key file.
    #[arg(short, long)]
    pub recipient: PathBuf,
    /// Metadata file to create [default: the output path plus .metadata].
    #[arg(long)]
    pub meta: Option<PathBuf>,
    /// Size of the read and write buffer, in bytes.
    #[arg(long, default_value_t = DEFAULT_BUFFER_SIZE as u64,
          value_parser = clap::value_parser!(u64).range(1..=MAX_BUFFER_SIZE as u64))]
    pub buffer_size: u64,
    /// Replace the output files if they exist.
    #[arg(long)]
    pub force: bool,
}

/// Options of `xwing decrypt`.
#[cfg(feature = "xwing")]
#[derive(Args)]
pub struct XwingDecryptArgs {
    /// Encrypted file.
    #[arg(short, long)]
    pub input: PathBuf,
    /// File to restore.
    #[arg(short, long)]
    pub output: PathBuf,
    /// Your private key file.
    #[arg(short, long)]
    pub key: PathBuf,
    /// Metadata file [default: the input path plus .metadata].
    #[arg(long)]
    pub meta: Option<PathBuf>,
    /// Size of the read and write buffer, in bytes.
    #[arg(long, default_value_t = DEFAULT_BUFFER_SIZE as u64,
          value_parser = clap::value_parser!(u64).range(1..=MAX_BUFFER_SIZE as u64))]
    pub buffer_size: u64,
    /// Replace the output file if it exists.
    #[arg(long)]
    pub force: bool,
}

/// The algorithms accepted by `-a`.
#[derive(Clone, Copy, ValueEnum)]
pub enum AlgorithmArg {
    /// DES, with a 56-bit key. Broken; for demonstration only.
    Des,
    /// AES with a 128-bit key.
    Aes128,
    /// AES with a 192-bit key.
    Aes192,
    /// AES with a 256-bit key.
    Aes256,
}

impl From<AlgorithmArg> for Algorithm {
    fn from(algorithm: AlgorithmArg) -> Self {
        match algorithm {
            AlgorithmArg::Des => Algorithm::Des,
            AlgorithmArg::Aes128 => Algorithm::Aes128,
            AlgorithmArg::Aes192 => Algorithm::Aes192,
            AlgorithmArg::Aes256 => Algorithm::Aes256,
        }
    }
}

/// The modes of operation accepted by `-m`.
#[derive(Clone, Copy, ValueEnum)]
pub enum ModeArg {
    /// Electronic codebook. Leaks patterns; for demonstration only.
    Ecb,
    /// Cipher block chaining.
    Cbc,
    /// Counter mode, with no padding.
    Ctr,
    /// Galois/Counter Mode: counter mode with an authentication tag. AES only.
    Gcm,
}

impl From<ModeArg> for Mode {
    fn from(mode: ModeArg) -> Self {
        match mode {
            ModeArg::Ecb => Mode::Ecb,
            ModeArg::Cbc => Mode::Cbc,
            ModeArg::Ctr => Mode::Ctr,
            ModeArg::Gcm => Mode::Gcm,
        }
    }
}

/// The padding schemes accepted by `-p`.
#[derive(Clone, Copy, ValueEnum)]
pub enum PaddingArg {
    /// PKCS#7.
    Pkcs7,
    /// PKCS#5.
    Pkcs5,
    /// ANSI X9.23 with zero fill.
    X923Zeros,
    /// ANSI X9.23 with random fill.
    X923Random,
}

impl From<PaddingArg> for Padding {
    fn from(padding: PaddingArg) -> Self {
        match padding {
            PaddingArg::Pkcs7 => Padding::Pkcs7,
            PaddingArg::Pkcs5 => Padding::Pkcs5,
            PaddingArg::X923Zeros => Padding::AnsiX923(Fill::Zeros),
            PaddingArg::X923Random => Padding::AnsiX923(Fill::Random),
        }
    }
}
