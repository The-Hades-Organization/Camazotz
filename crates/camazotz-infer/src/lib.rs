//! Inferência do protocolo: enquadramento, tipos de mensagem, divisão em campos, detectores de semântica (cada um
//! com nota de confiança) e máquina de estados da conversa.
//!
//! Implementadas até agora: a etapa de mensagens e a de tipos. [`Flow::collect`] agrupa as mensagens da captura em
//! fluxos direcionais, [`analyze`] detecta o enquadramento (prefixo de tamanho, delimitador, tamanho fixo ou
//! datagrama), separa as mensagens, diz se o fluxo é texto ou binário e marca trechos de entropia alta.
//! [`infer_types`] agrupa as mensagens em tipos, acha o campo de opcode, registra o sentido e pareia pedidos com
//! respostas. Cada decisão leva nota de confiança e evidência. A divisão em campos ainda não existe: ver
//! `docs/roadmap.md`.

mod analyze;
mod cluster;
mod content;
mod delimiter;
mod entropy;
mod fixed_size;
mod flow;
mod framing;
mod length_prefix;
mod message_types;
mod opcode;
mod pairing;

pub use analyze::{FlowAnalysis, analyze};
pub use content::{Classification, ContentKind, classify};
pub use entropy::{EntropySpan, THRESHOLD_BITS, WINDOW_BYTES, find_high_entropy, shannon_entropy};
pub use flow::{DEFAULT_MAX_FLOW_BYTES, Flow};
pub use framing::{
    Decision, Endianness, Framing, LengthCounts, LengthEncoding, LengthPrefix, MIN_CONFIDENCE, Split,
    detect_stream_framing, split,
};
pub use message_types::{
    InferredType, MessageRef, OpcodeDecision, OpcodeValue, Pairing, PairingSummary, TypeAnalysis, infer_types,
};
pub use opcode::OpcodeField;
pub use pairing::PairingMethod;
