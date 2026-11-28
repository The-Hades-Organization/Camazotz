//! Entrada do Camazotz: leitura de `pcap`/`pcapng`, remontagem de fluxos TCP, sessões UDP e o `relay` que grava a
//! conversa entre o cliente legítimo e o dispositivo com a direção de cada mensagem.
//!
//! Ainda sem implementação: ver `docs/roadmap.md` (v0.1.0, área Captura).

mod relay;

pub use relay::recording;
pub use relay::{
    Clock, MAX_PAYLOAD, Record, RecordingError, RecordingReader, RecordingWriter, Relay, RelayConfig, RelayError,
    RelayReport, system_clock,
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
