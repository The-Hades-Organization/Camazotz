use serde::{Deserialize, Serialize};

/// As ações do operador (rótulos de captura) em que um tipo de mensagem apareceu na gravação que originou a
/// especificação. Só informa a origem do tipo; o simulador não depende dele.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageActions {
    /// `id` do tipo de mensagem.
    pub message: String,
    /// Nomes das ações, sem repetir, na ordem em que apareceram na gravação.
    pub actions: Vec<String>,
}
