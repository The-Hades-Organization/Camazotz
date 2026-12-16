//! A execução do `camazotz simulate` como biblioteca (feature `cli`): as opções de linha de comando, a leitura das
//! fontes, a montagem do simulador e o servidor ou cliente de rede. O `camazotz simulate` e um executável gerado
//! chamam o mesmo [`run`].
//!
//! O `camazotz simulate` usa [`SimulateArgs`], com `--spec` e `--recording` obrigatórios. Um executável com as fontes
//! embutidas declara o próprio `Parser` com [`SimulateOptions`] em `#[command(flatten)]` e monta as [`Sources`]:
//!
//! ```no_run
//! use camazotz_sim::cli::{SimulateOptions, Source, Sources, run};
//! use clap::Parser;
//!
//! #[derive(Parser)]
//! struct Args {
//!     #[command(flatten)]
//!     options: SimulateOptions,
//! }
//!
//! # async fn start() -> Result<(), camazotz_sim::cli::error::CliError> {
//! let args = Args::parse();
//! let sources = Sources {
//!     spec: Source::Embedded("{ ... }"),
//!     recording: Source::Embedded("{ ... }"),
//!     manifest: None,
//! };
//! run(&sources, &args.options, None).await
//! # }
//! ```
//!
//! No `camazotz simulate`, `--channel` exige `--manifest`. Um executável com manifesto embutido de vários canais solta
//! a exigência no próprio `Parser`:
//! `#[command(mut_arg("channel", |arg| arg.requires(clap::builder::Resettable::Reset)))]`. Com a gravação embutida,
//! o manifesto embutido não é consultado, e `--filter`, `--manifest`, `--channel`, `--role`, `--tls-keylog`,
//! `--decrypt-plugin` e `--decrypt-plugin-timeout-ms` são erro de uso.

//!
//! Um executável com vários canais embutidos chama [`run_channels`], que roda cada canal por esse mesmo caminho.

#![deny(missing_docs)]

mod args;
mod channels;
pub mod dataset;
pub mod decryption;
pub mod error;
mod identities;
pub mod manifest;
pub mod profile;
mod run;
mod serve;
mod shared;
mod source;

pub use args::{SimulateArgs, SimulateOptions, SourceArgs};
pub use channels::{BuiltInChannel, run_channels};
pub use run::run;
pub use source::{Source, Sources, load_spec};
