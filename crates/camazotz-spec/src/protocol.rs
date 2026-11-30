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
    /// Presente quando a especificação saiu de tráfego decifrado.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decryption: Option<Decryption>,
}

/// Como o tráfego foi decifrado antes da inferência.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecryptionMethod {
    /// TLS, com os segredos de um key log.
    Tls,
    /// Um plugin de cifra sobre entrada e saída padrão.
    Plugin,
}

/// Registro de que a especificação vem de tráfego decifrado. Nunca guarda chave, caminho nem argumento.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decryption {
    pub method: DecryptionMethod,
    /// Só `tls`: as versões TLS vistas, como `1.2` e `1.3`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub versions: Vec<String>,
    /// Só `plugin`: o nome que o plugin deu na primeira resposta.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// Maior tamanho do nome de um plugin de cifra.
pub const MAX_PLUGIN_NAME_LEN: usize = 32;

impl Decryption {
    /// `name` é `[a-z0-9-]{1,32}`.
    pub fn is_valid_plugin_name(name: &str) -> bool {
        (1..=MAX_PLUGIN_NAME_LEN).contains(&name.len())
            && name
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    }

    pub(crate) fn validate(&self) -> Result<(), crate::SpecError> {
        let invalid = |reason: &str| Err(crate::SpecError::Invalid(format!("protocol.decryption {reason}")));
        match self.method {
            DecryptionMethod::Tls => {
                if self.versions.is_empty() {
                    return invalid("with method `tls` needs a non-empty `versions`");
                }
                if self.name.is_some() {
                    return invalid("with method `tls` cannot have a `name`");
                }
            }
            DecryptionMethod::Plugin => {
                if !self.versions.is_empty() {
                    return invalid("with method `plugin` cannot have `versions`");
                }
                match &self.name {
                    Some(name) if Self::is_valid_plugin_name(name) => {}
                    _ => return invalid("with method `plugin` needs a `name` of 1 to 32 characters in [a-z0-9-]"),
                }
            }
        }
        Ok(())
    }
}
