//! Inferência do protocolo: enquadramento, tipos de mensagem, divisão em campos, detectores de semântica (cada um
//! com nota de confiança) e máquina de estados da conversa.
//!
//! Implementadas até agora: as etapas de mensagens, tipos e campos. [`Flow::collect`] agrupa as mensagens da captura em
//! fluxos direcionais, [`analyze`] detecta o enquadramento (prefixo de tamanho, delimitador, tamanho fixo ou
//! datagrama; bloco de cabeçalhos e byte de status também), separa as mensagens, diz se o fluxo é texto ou binário e
//! marca trechos de entropia alta.
//! [`infer_types`] agrupa as mensagens em tipos, acha o campo de opcode, registra o sentido e pareia pedidos com
//! respostas. [`infer_fields`] alinha as mensagens de cada tipo, divide em campos e infere largura e ordem dos bytes.
//! Cada decisão leva nota de confiança e evidência. Classes semânticas ficam para a etapa de detectores.
//! [`infer_states`] infere a máquina de estados da conversa por k-tails sobre as sessões.

mod align;
mod analyze;
mod answered;
mod ascii_length;
mod cluster;
mod content;
mod data;
mod delimiter;
mod detect;
mod detect_checksum;
mod detect_constant;
mod detect_counter;
mod detect_echo;
mod detect_enumeration;
mod detect_records;
mod detect_sensitive;
mod detect_session;
mod detect_size;
mod detect_string;
mod detect_timestamp;
mod detect_tlv;
mod detect_variants;
mod detect_volatile;
mod entropy;
mod fields;
mod fields_text;
mod fixed_size;
mod flow;
mod framing;
mod framing_header;
mod fsm;
mod json_detect;
mod json_fields;
mod json_offset;
mod ktails;
mod length_prefix;
mod message_types;
mod node_key;
mod opcode;
mod overrides;
mod pair_by_value;
mod pairing;
mod rw_link;
mod segment_consensus;
mod segment_delta;
mod selector;
mod spec_build;
mod status_byte;
mod structure_build;
mod timing;
mod tlv_key;
mod type_key;

pub use analyze::{FlowAnalysis, analyze};
pub use answered::with_answered_opcodes;
pub use content::{Classification, ContentKind, classify};
pub use data::with_data;
pub use detect::{
    Alternative, Candidate, DetectionAnalysis, FieldDetection, MIN_CONSTANT_SAMPLES, TypeDetections, class_name,
    detect_fields,
};
pub use detect_checksum::ChecksumFinding;
pub use detect_sensitive::{detect_sensitive, mark_sensitive};
pub use entropy::{
    EntropySpan, POOLED_MIN_BYTES, RELATIVE_THRESHOLD, WINDOW_BYTES, expected_uniform_entropy, find_high_entropy,
    shannon_entropy,
};
pub use fields::{FieldAnalysis, FieldLength, InferredField, Segmenter, TypeFields, infer_fields, infer_fields_with};
pub use flow::{DEFAULT_MAX_FLOW_BYTES, Flow};
pub use framing::{
    AsciiLength, Decision, Endianness, Framing, HeaderBlock, LengthAnchor, LengthCounts, LengthEncoding, LengthPrefix,
    MIN_CONFIDENCE, Split, StatusFraming, detect_stream_framing, split,
};
pub use framing_header::with_framing;
pub use fsm::{DEFAULT_K, MAX_K, StatesOptions, alternating_order, infer_states};
pub use json_fields::infer_json_bodies;
pub use message_types::{
    InferredType, MessageRef, OpcodeDecision, OpcodeValue, Pairing, PairingSummary, TypeAnalysis, infer_types,
};
pub use node_key::with_tlv_keys;
pub use opcode::OpcodeField;
pub use overrides::{OverrideError, OverrideWarning, apply_override, apply_overrides};
pub use pairing::{NodeSteps, PairingMethod};
pub use selector::with_selectors;
pub use spec_build::{
    InitiativeEvidence, build_spec, build_spec_with_evidence, build_spec_with_states, infer_spec, with_json_bodies,
    with_overrides, with_timing,
};
pub use structure_build::with_structures;
pub use timing::{MIN_INTERVAL_SAMPLES, SessionClose, infer_timing};
