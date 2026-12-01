//! Modelo da especificação inferida (tipos de mensagem, campos, semântica dos campos, máquina de estados, modelo de
//! tempo) e a serialização dela. A especificação é a fonte de todas as saídas do Camazotz.
//!
//! Em disco, a especificação é JSON (`docs/decisions.md`); o formato está em `docs/spec-format.md`. Esta versão cobre
//! o que o v0.1.0 precisa: protocolo, tipos de mensagem, campos com as seis classes semânticas e o registro de
//! fidelidade por resposta. A máquina de estados da conversa (`states`) entra como seção opcional; CRC e timestamp entram
//! no v0.2.0, como valores novos das enumerações.

mod actions;
mod body;
mod body_key;
mod checksum;
mod compare;
mod data;
mod error;
mod fidelity;
mod field;
mod framing;
mod hex;
mod json_scan;
mod message;
mod overrides;
mod protocol;
mod selector;
mod sensitive;
mod spec;
mod states;
mod structure;
mod timing;
mod tlv_key;

pub use actions::MessageActions;
pub use body::{
    BodySchema, JsonClass, JsonField, JsonTimestampFormat, JsonType, LengthRange, MessageBody, NumericRange,
};
pub use body_key::{BodyKey, first_body_element};
pub use checksum::encode_value;
pub use compare::{
    Change, ChangeKind, CompareError, Comparison, LAYOUT_SIMILARITY_MIN, Summary, TypeRef, UNCERTAIN_CONFIDENCE_BELOW,
    UNCERTAIN_EVIDENCE_BELOW, compare,
};
pub use data::{AccessKind, DataAccess, DataLink, DataModel, DataRef, DataTarget};
pub use error::SpecError;
pub use fidelity::{FallbackReason, FidelityLevel, ResponseFidelity};
pub use field::{
    ChecksumAlgorithm, ChecksumPosition, ChecksumRule, Confidence, CounterRule, CrcParams, EchoRule, Endianness, Field,
    FieldRule, MAX_WIDTH_SOURCE_BYTES, SemanticClass, SessionIdRule, SessionOrigin, SizeRule, SizeSpan, StringEncoding,
    TimestampFormat, TimestampRule,
};
pub use framing::{
    ChunkedBody, FIRST_STATUS_BYTE, MAX_STATUS_DATA_BYTES, StatusBlock, StatusDataBytes, StatusFraming, StreamFraming,
    StreamFramings, chunked_body, is_chunked_value,
};
pub use json_scan::{
    JsonNode, JsonScan, MAX_DEPTH as JSON_MAX_DEPTH, MAX_NODES as JSON_MAX_NODES, item_path, key_path,
    scan as scan_json, scan_prefix as scan_json_prefix,
};
pub use message::{
    BoundaryProposer, Direction, DisputedBoundary, Initiative, InitiativeBasis, MessageRole, MessageType, Opcode,
    Segmentation, SegmentationMethod, TYPE_KEY_HEADER_REACH, TypeKey, trim_line_terminator,
};
pub use overrides::{Override, OverrideAction, OverrideTarget};
pub use protocol::{Decryption, DecryptionMethod, DeviceRole, MAX_PLUGIN_NAME_LEN, Protocol, Transport};
pub use selector::{Selector, SelectorSource, TypeSelectors};
pub use sensitive::{SensitiveKind, SensitiveMark};
pub use spec::{SCHEMA_VERSION, Spec};
pub use states::{State, StateMachine, StateTag, Transition, TransitionTag};
pub use structure::{
    BlockSpan, IdentifierEncoding, LengthForm, MAX_BASE128_TAG, MAX_STRUCTURE_DEPTH, NodeClass, Occurs, Structure,
    StructureNode, StructureShape, TagForm, ValueLengthRange, base128_tag_width, normalized_path, parent_path,
    path_matches, path_steps, read_leaf, walk_blocks,
};
pub use timing::{DurationStats, TimingModel, TypeTiming};
pub use tlv_key::TlvTypeKey;
