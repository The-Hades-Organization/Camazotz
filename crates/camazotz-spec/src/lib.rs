//! Modelo da especificação inferida (tipos de mensagem, campos, semântica dos campos, máquina de estados, modelo de
//! tempo) e a serialização dela. A especificação é a fonte de todas as saídas do Camazotz.
//!
//! Em disco, a especificação é JSON (`docs/decisions.md`); o formato está em `docs/spec-format.md`. Esta versão cobre
//! o que o v0.1.0 precisa: protocolo, tipos de mensagem, campos com as seis classes semânticas e o registro de
//! fidelidade por resposta. CRC, timestamp e estado entram no v0.2.0, como valores novos das enumerações.

mod checksum;
mod error;
mod fidelity;
mod field;
mod hex;
mod message;
mod protocol;
mod spec;

pub use checksum::encode_value;
pub use error::SpecError;
pub use fidelity::{FallbackReason, FidelityLevel, ResponseFidelity};
pub use field::{
    ChecksumAlgorithm, ChecksumPosition, ChecksumRule, Confidence, CounterRule, CrcParams, EchoRule, Endianness, Field,
    FieldRule, SemanticClass, SessionIdRule, SessionOrigin, SizeRule, SizeSpan, StringEncoding, TimestampFormat,
    TimestampRule,
};
pub use message::{
    Direction, Initiative, InitiativeBasis, MessageRole, MessageType, Opcode, TYPE_KEY_HEADER_REACH, TypeKey,
};
pub use protocol::{DeviceRole, Protocol, Transport};
pub use spec::{SCHEMA_VERSION, Spec};
