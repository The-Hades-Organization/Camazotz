use serde::{Deserialize, Serialize};

/// Transporte em que o protocolo trafega.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    Tcp,
    Udp,
}

/// Papel do dispositivo na conversa: quem aceita a conexão e quem a inicia.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceRole {
    /// O cliente se conecta ao dispositivo.
    Server,
    /// O dispositivo disca para fora.
    Client,
}

/// Identificação do protocolo descrito pela especificação.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Protocol {
    /// Nome neutro dado pelo usuário (por exemplo `target-01`).
    pub name: String,
    pub transport: Transport,
    pub device_role: DeviceRole,
    /// Porta do lado servidor, quando conhecida.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
}
