//! Modelo da especificação inferida (tipos de mensagem, campos, semântica dos campos, máquina de estados, modelo de
//! tempo) e a serialização dela. A especificação é a fonte de todas as saídas do Camazotz.
//!
//! O formato em disco ainda não foi decidido: ver `docs/decisions.md` (questões em aberto).

/// Nível de fidelidade de um simulador ou de uma resposta dele. Ver `docs/fidelity.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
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
