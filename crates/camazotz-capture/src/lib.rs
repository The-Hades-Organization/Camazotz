//! Entrada do Camazotz: leitura de `pcap`/`pcapng`, remontagem de fluxos TCP, sessões UDP e o `relay` que grava a
//! conversa entre o cliente legítimo e o dispositivo com a direção de cada mensagem.
//!
//! A leitura de capturas está em [`Capture`]: `Capture::open` mapeia o arquivo, `Capture::packets` itera os pacotes e
//! `Capture::messages` entrega mensagens com instante, sessão e [`Direction`]. O `relay` grava a conversa e, com `camazotz mark`, os rótulos de ação.

mod decrypt;
mod export;
mod labels;
mod live;
mod mask;
mod mask_detect;
mod mask_json;
mod mask_rules;
mod mask_spec;
mod pcap;
mod pcap_decode;
mod pcap_filter;
mod pcapng;
mod sanitize;
mod stream;
mod stream_tcp;

pub use decrypt::{
    Counts as DecryptCounts, DEFAULT_PLUGIN_TIMEOUT_MS, DecryptError, Decryptor, KeyLog, KeyLogError, MAX_KEYLOG_BYTES,
    MAX_PLUGIN_TIMEOUT_MS, MIN_PLUGIN_TIMEOUT_MS, Method as DecryptMethod, PluginConfig, Summary as DecryptSummary,
};
pub use export::{ExportSummary, SYNTHETIC_MSS, export_sanitized, is_recording_file, sanitize_recording, write_pcap};
pub use labels::{ActionSpan, LabelTracker, action_names, action_spans};
pub use live::{
    DEFAULT_SNAPLEN, LIVE_ENABLED, LiveConfig, LiveError, LiveSummary, MAX_FILTER_LEN, MAX_SNAPLEN, PcapngWriter,
    capture_live,
};
pub use mask::{KindCount, MIN_LITERAL_LEN, MaskReport, Masker, SensitiveKind, random_seed};
pub use mask_detect::{key_kind, value_kind};
pub use mask_json::{JsonPath, JsonPathError};
pub use mask_rules::{FieldRef, MaskRules, MaskRulesError};
pub use mask_spec::{mask_spec, register_field_literals};
pub use pcap::{Capture, CaptureError, LinkType, Packet, Packets, Timestamp};
pub use pcap_decode::Transport;
pub use pcap_filter::Filter;
pub use sanitize::{SanitizeError, SanitizeStats, Sanitized, SanitizedFrame, sanitize_capture};
pub use stream::{Content, DEFAULT_MAX_BUFFERED_BYTES, Message, Messages, Options, SessionId, SessionInfo, Stats};

mod relay;

#[cfg(unix)]
pub use relay::control::{Command as ControlCommand, ControlError, send_command};

pub use relay::recording;
pub use relay::{
    Clock, Entry, MAX_ACTION, MAX_PAYLOAD, Mark, Record, RecordingError, RecordingReader, RecordingTransport,
    RecordingWriter, Relay, RelayConfig, RelayError, RelayReport, system_clock,
};

/// Direção de uma mensagem em relação ao dispositivo observado.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction {
    /// Do dispositivo para o cliente.
    FromDevice,
    /// Do cliente para o dispositivo.
    ToDevice,
}

/// Papel do dispositivo na conexão.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeviceRole {
    /// O cliente conecta no dispositivo.
    Server,
    /// O dispositivo disca para o servidor.
    Client,
}
