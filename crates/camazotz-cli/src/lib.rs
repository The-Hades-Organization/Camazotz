//! Biblioteca interna do crate `camazotz-cli`: a lógica que os subcomandos usam.

pub mod cli;
pub mod commands;
pub mod describe;
pub mod hex;

// Moram em `camazotz-sim` para o `simulate` e o executável gerado usarem o mesmo código.
pub use camazotz_sim::cli::{dataset, decryption, error, manifest, profile};
