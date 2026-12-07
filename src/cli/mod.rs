//! The command-line interface: argument parsing, the commands and the memory
//! counter behind the reported peak heap.

pub mod args;
pub mod commands;
pub mod memory;
mod pixel;
#[cfg(feature = "xwing")]
mod xwing;
