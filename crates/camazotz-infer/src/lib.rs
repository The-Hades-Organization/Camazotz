//! Inferência do protocolo: enquadramento, tipos de mensagem, divisão em campos, detectores de semântica (cada um
//! com nota de confiança) e máquina de estados da conversa.
//!
//! Implementada até agora: a etapa de mensagens. [`Flow::collect`] agrupa as mensagens da captura em fluxos
//! direcionais, [`analyze`] detecta o enquadramento (prefixo de tamanho, delimitador, tamanho fixo ou datagrama),
//! separa as mensagens, diz se o fluxo é texto ou binário e marca trechos de entropia alta. Cada decisão leva nota
//! de confiança e evidência. Agrupamento em tipos e divisão em campos ainda não existem: ver `docs/roadmap.md`.

mod analyze;
mod content;
mod delimiter;
mod entropy;
mod fixed_size;
mod flow;
mod framing;
mod length_prefix;

pub use analyze::{FlowAnalysis, analyze};
pub use content::{Classification, ContentKind, classify};
pub use entropy::{EntropySpan, THRESHOLD_BITS, WINDOW_BYTES, find_high_entropy, shannon_entropy};
pub use flow::{DEFAULT_MAX_FLOW_BYTES, Flow};
pub use framing::{
    Decision, Endianness, Framing, LengthCounts, LengthEncoding, LengthPrefix, MIN_CONFIDENCE, Split,
    detect_stream_framing, split,
};
