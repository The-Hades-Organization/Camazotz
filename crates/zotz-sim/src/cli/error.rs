//! Erros da linha de comando e os códigos de saída documentados.

use std::fmt;
use std::process::ExitCode;

/// Código de saída: sucesso.
pub const EXIT_OK: u8 = 0;
/// Código de saída: falha de execução (arquivo ilegível ou inválido, rede, gravação).
pub const EXIT_FAILURE: u8 = 1;
/// Código de saída: uso incorreto (o `clap` também usa 2 para argumentos que não leem).
pub const EXIT_USAGE: u8 = 2;
/// Código de saída: o comando rodou, mas o resultado não passou (aceitação incompleta, porcentagem abaixo do mínimo).
pub const EXIT_CHECK_FAILED: u8 = 3;
/// Código de saída: o comando rodou, mas não havia nada a fazer com a entrada: `fidelity` sem nenhuma troca ou nível
/// medido, ou `infer` sem nenhum tipo de pedido num alvo com mensagens dos dois sentidos (a especificação é gravada,
/// mas um simulador não teria o que responder).
pub const EXIT_NOTHING_TO_DO: u8 = 4;

/// Falha de um subcomando: a mensagem vai para o stderr e o código vira o código de saída do processo.
#[derive(Debug)]
pub struct CliError {
    code: u8,
    message: String,
}

impl CliError {
    /// Falha de execução ([`EXIT_FAILURE`]).
    pub fn failure(message: impl Into<String>) -> Self {
        Self {
            code: EXIT_FAILURE,
            message: message.into(),
        }
    }

    /// Uso incorreto ([`EXIT_USAGE`]).
    pub fn usage(message: impl Into<String>) -> Self {
        Self {
            code: EXIT_USAGE,
            message: message.into(),
        }
    }

    /// O resultado não passou ([`EXIT_CHECK_FAILED`]).
    pub fn check_failed(message: impl Into<String>) -> Self {
        Self {
            code: EXIT_CHECK_FAILED,
            message: message.into(),
        }
    }

    /// Nada a fazer com a entrada ([`EXIT_NOTHING_TO_DO`]).
    pub fn nothing_to_do(message: impl Into<String>) -> Self {
        Self {
            code: EXIT_NOTHING_TO_DO,
            message: message.into(),
        }
    }

    /// Falha de execução com o contexto à frente do erro de origem.
    pub fn context(context: impl fmt::Display, source: impl fmt::Display) -> Self {
        Self::failure(format!("{context}: {source}"))
    }

    /// O código de saída do processo.
    pub fn exit_code(&self) -> ExitCode {
        ExitCode::from(self.code)
    }

    /// O código de saída como número.
    pub fn code(&self) -> u8 {
        self.code
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for CliError {}
