use serde::{Deserialize, Serialize};

/// Nível de fidelidade de um simulador ou de uma resposta dele. Ver `docs/fidelity.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FidelityLevel {
    /// Repete a resposta gravada para um pedido idêntico.
    Replay = 0,
    /// Recalcula contadores, tamanhos, CRCs, timestamps e identificadores ecoados.
    DynamicFields = 1,
    /// Segue a máquina de estados da conversa.
    ConversationState = 2,
    /// Guarda o que foi escrito e devolve nas leituras seguintes.
    StatefulData = 3,
    /// Respeita intervalos e timeouts e emite mensagens espontâneas.
    TimingAndEvents = 4,
    /// Comportamento interno escrito por humano nos ganchos gerados.
    Behavior = 5,
}

/// Por que uma resposta caiu para replay em vez do nível mais alto. Só ganha valores.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FallbackReason {
    /// Nenhum tipo de pedido conhecido casa com o que chegou.
    UnknownRequest,
    /// O plano de resposta não reproduziu as gravações de que veio.
    PlanDidNotReproduce,
    /// Uma escrita não pôde ser ligada a nenhuma leitura.
    UnlinkedWrite,
}

/// Nível que produziu uma resposta e, quando houve queda para replay, o motivo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseFidelity {
    pub level: FidelityLevel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_reason: Option<FallbackReason>,
}

impl ResponseFidelity {
    /// Resposta produzida em `level`, sem queda.
    pub fn at(level: FidelityLevel) -> Self {
        Self {
            level,
            fallback_reason: None,
        }
    }

    /// Resposta que caiu para replay pelo motivo dado.
    pub fn fallback(reason: FallbackReason) -> Self {
        Self {
            level: FidelityLevel::Replay,
            fallback_reason: Some(reason),
        }
    }
}
