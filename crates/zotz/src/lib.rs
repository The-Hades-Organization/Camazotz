//! Biblioteca interna do crate `zotz`: a lógica que os subcomandos usam.

pub mod cli;
pub mod commands;
pub mod describe;
pub mod hex;

// Moram em `zotz-sim` para o `simulate` e o executável gerado usarem o mesmo código.
pub use zotz_sim::cli::{dataset, decryption, error, manifest, profile};
