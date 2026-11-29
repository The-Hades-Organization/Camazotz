use serde::{Deserialize, Serialize};

/// Natureza de um valor sensível. Decide a forma do valor fictício que o substitui e o rótulo do relatório.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SensitiveKind {
    /// Usuário, senha, token, chave ou cabeçalho de autenticação.
    Credential,
    /// Número de série ou identificador de dispositivo.
    Serial,
    /// Endereço MAC.
    Mac,
    /// Endereço IP.
    Ip,
    /// Marcado à mão por um arquivo de máscara.
    Custom,
}

impl SensitiveKind {
    /// O nome da classe como aparece no arquivo, no relatório e na linha de comando.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Credential => "credential",
            Self::Serial => "serial",
            Self::Mac => "mac",
            Self::Ip => "ip",
            Self::Custom => "custom",
        }
    }
}

/// Marca de campo sensível: o campo `field` do tipo `message` carrega valores que não devem sair da máquina.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SensitiveMark {
    /// `id` do tipo de mensagem.
    pub message: String,
    /// `name` do campo dentro do tipo.
    pub field: String,
    pub kind: SensitiveKind,
}
