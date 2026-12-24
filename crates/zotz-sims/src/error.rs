//! Os erros do gerenciador.

use std::fmt;
use std::path::PathBuf;

/// O que pode dar errado ao ler o catálogo, compilar, executar ou guardar uma configuração.
#[derive(Debug)]
pub enum SimsError {
    /// Leitura ou escrita de um arquivo.
    Io {
        /// O arquivo ou a pasta.
        path: PathBuf,
        /// O erro do sistema.
        source: std::io::Error,
    },
    /// Um arquivo que não se lê como o esperado.
    Format {
        /// O arquivo.
        path: PathBuf,
        /// O que está errado.
        reason: String,
    },
    /// Pacote ou versão que o catálogo não tem.
    Unknown(String),
    /// Pedido que não pode ser atendido como está (opção desconhecida, versão sem executável, endereços que não
    /// cabem).
    Invalid(String),
    /// Um programa que terminou com erro.
    Failed(String),
}

impl SimsError {
    pub(crate) fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }

    pub(crate) fn format(path: impl Into<PathBuf>, reason: impl fmt::Display) -> Self {
        Self::Format {
            path: path.into(),
            reason: reason.to_string(),
        }
    }
}

impl fmt::Display for SimsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, source } => write!(f, "{}: {source}", path.display()),
            Self::Format { path, reason } => write!(f, "{}: {reason}", path.display()),
            Self::Unknown(what) | Self::Invalid(what) | Self::Failed(what) => f.write_str(what),
        }
    }
}

impl std::error::Error for SimsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}
