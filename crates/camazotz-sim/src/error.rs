use std::fmt;
use std::io;

use camazotz_spec::SpecError;

use crate::identity::IdentityError;
use crate::store::StoreError;

/// Falha ao montar o plano de resposta ou ao servir uma sessão.
#[derive(Debug)]
pub enum SimError {
    /// A especificação não lê ou não valida.
    Spec(SpecError),
    /// A gravação de evidência está malformada (linha ilegível, mensagem vazia).
    InvalidRecording(String),
    /// A gravação não tem nenhum par pedido/resposta nem abertura que o simulador possa repetir.
    NothingToReplay,
    /// Nenhum pedido gravado traz um resumo que se reproduza com a senha dada.
    NoPasswordProof,
    /// O peer mandou mais bytes sem fechar uma mensagem do que o teto configurado.
    MessageTooLarge { limit: usize },
    /// O script de eventos não lê ou não casa com a especificação.
    InvalidEvents(String),
    /// A identidade fictícia não se aplica à especificação e à gravação.
    Identity(IdentityError),
    /// Falha de rede ou de escrita do log de sessão.
    Io(io::Error),
    /// Falha ao ler ou gravar o armazenamento de estado do dispositivo.
    Store(StoreError),
}

impl fmt::Display for SimError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Spec(err) => write!(f, "{err}"),
            Self::InvalidRecording(reason) => write!(f, "invalid recording: {reason}"),
            Self::NothingToReplay => write!(
                f,
                "the recording has no request/response pair or device-initiated message to replay"
            ),
            Self::NoPasswordProof => write!(
                f,
                "no recorded request carries a proof computed with this password (SHA-1 or SHA-256 over up to two \
                 request values and the password)"
            ),
            Self::MessageTooLarge { limit } => {
                write!(f, "peer sent more than {limit} bytes without completing a message")
            }
            Self::InvalidEvents(reason) => write!(f, "invalid event script: {reason}"),
            Self::Identity(err) => write!(f, "{err}"),
            Self::Io(err) => write!(f, "i/o error: {err}"),
            Self::Store(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for SimError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Spec(err) => Some(err),
            Self::Io(err) => Some(err),
            Self::Store(err) => Some(err),
            Self::Identity(err) => Some(err),
            Self::InvalidRecording(_)
            | Self::NothingToReplay
            | Self::NoPasswordProof
            | Self::MessageTooLarge { .. }
            | Self::InvalidEvents(_) => None,
        }
    }
}

impl From<IdentityError> for SimError {
    fn from(err: IdentityError) -> Self {
        Self::Identity(err)
    }
}

impl From<SpecError> for SimError {
    fn from(err: SpecError) -> Self {
        Self::Spec(err)
    }
}

impl From<io::Error> for SimError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<StoreError> for SimError {
    fn from(err: StoreError) -> Self {
        Self::Store(err)
    }
}
