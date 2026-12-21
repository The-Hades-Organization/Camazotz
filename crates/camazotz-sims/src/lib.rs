//! O gerenciador global dos simuladores gerados: o catálogo de pacotes e versões de uma pasta, o build de cada versão,
//! as opções que um simulador aceita, a execução de frotas com o plano de endereços, as configurações salvas com nome
//! e o consumo de cada processo. A CLI (`camazotz sims`), o servidor MCP e a interface gráfica usam esta biblioteca;
//! com a interface aberta, o MCP age por ela ([`control`]).
//!
//! A pasta de simuladores tem um diretório por pacote e, nele, um por versão:
//!
//! ```text
//! <raiz>/<pacote>/<versão>/src/Cargo.toml   o crate gerado por `camazotz emit simulator`
//! <raiz>/<pacote>/<versão>/bin/<executável> um executável pronto (opcional)
//! <raiz>/<pacote>/<versão>/sims.toml        opções próprias do pacote (opcional)
//! ```

#![deny(missing_docs)]

pub mod build;
pub mod catalog;
pub mod configs;
pub mod control;
pub mod error;
pub mod mcp;
pub mod monitor;
pub mod options;
pub mod paths;
pub mod ports;
pub mod run;

pub use catalog::{Catalog, ExtraOption, Package, Version};
pub use configs::{Change, SavedConfig};
pub use error::SimsError;
pub use options::{OptionKind, OptionSpec};
pub use paths::Paths;
pub use run::{RunConfig, RunRecord};
