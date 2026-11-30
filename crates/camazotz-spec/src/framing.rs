use serde::{Deserialize, Serialize};

use crate::error::SpecError;

/// Como as mensagens de um sentido se separam no fluxo TCP, quando o tipo sozinho não basta para o simulador.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StreamFraming {
    /// Linha inicial, cabeçalhos `Nome: valor` terminados por CRLF, linha vazia e corpo. O tamanho do corpo é o valor
    /// decimal do cabeçalho `length_header` (comparado sem diferenciar maiúsculas); sem ele na mensagem, o corpo é
    /// vazio. Sem `length_header`, a mensagem termina na linha vazia.
    HeaderBlock {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        length_header: Option<String>,
    },
    /// Como `header_block`, com quadros binários intercalados entre os blocos: o byte `marker`, um byte de canal, o
    /// tamanho do conteúdo em 16 bits (ordem de rede) e o conteúdo.
    InterleavedHeaderBlock {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        length_header: Option<String>,
        marker: u8,
    },
    /// Cada mensagem abre com um byte de status (0x80 ou mais) e os bytes de dados são menores que 0x80.
    StatusByte(StatusFraming),
}

/// Primeiro valor que um byte de status pode ter; abaixo dele o byte é de dados.
pub const FIRST_STATUS_BYTE: u8 = 0x80;

/// Maior número de bytes de dados que uma regra por status pode declarar.
pub const MAX_STATUS_DATA_BYTES: usize = 1 << 16;

/// Regras do enquadramento por byte de status.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusFraming {
    /// Par de status que abre e fecha um bloco sem campo de tamanho.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block: Option<StatusBlock>,
    /// Quantos bytes de dados seguem cada status. Um status fora das faixas não tem número fixo: a mensagem vai até o
    /// próximo byte de status.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub data_bytes: Vec<StatusDataBytes>,
}

impl StatusFraming {
    /// Número fixo de bytes de dados do status, quando há regra.
    pub fn data_bytes_of(&self, status: u8) -> Option<usize> {
        self.data_bytes
            .iter()
            .find(|rule| (rule.from..=rule.to).contains(&status))
            .map(|rule| rule.count)
    }
}

/// Status de início e de fim de um bloco.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusBlock {
    pub start: u8,
    pub end: u8,
}

/// Número de bytes de dados dos status de `from` a `to`, inclusive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusDataBytes {
    pub from: u8,
    pub to: u8,
    pub count: usize,
}

fn validate_status(framing: &StatusFraming, direction: &str) -> Result<(), SpecError> {
    let invalid = |what: &str| Err(SpecError::Invalid(format!("framing `{direction}` {what}")));
    if let Some(block) = framing.block
        && (block.start < FIRST_STATUS_BYTE || block.end < FIRST_STATUS_BYTE || block.start == block.end)
    {
        return invalid("needs two distinct status bytes (0x80 or above) to open and close a block");
    }
    for rule in &framing.data_bytes {
        if rule.from < FIRST_STATUS_BYTE || rule.from > rule.to {
            return invalid("has a data rule whose range is not a range of status bytes");
        }
        if rule.count > MAX_STATUS_DATA_BYTES {
            return invalid("has a data rule with too many data bytes");
        }
    }
    Ok(())
}

fn validate_header_name(name: Option<&str>, direction: &str) -> Result<(), SpecError> {
    let Some(name) = name else {
        return Ok(());
    };
    let token = !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'));
    if token {
        Ok(())
    } else {
        Err(SpecError::Invalid(format!(
            "framing `{direction}` names the length header `{name}`, which is not a header name"
        )))
    }
}

impl StreamFraming {
    fn validate(&self, direction: &str) -> Result<(), SpecError> {
        match self {
            Self::HeaderBlock { length_header } => validate_header_name(length_header.as_deref(), direction),
            Self::InterleavedHeaderBlock { length_header, marker } => {
                if marker.is_ascii_whitespace() || *marker == 0 {
                    return Err(SpecError::Invalid(format!(
                        "framing `{direction}` uses a blank byte as the interleaved frame marker"
                    )));
                }
                validate_header_name(length_header.as_deref(), direction)
            }
            Self::StatusByte(status) => validate_status(status, direction),
        }
    }
}

/// Enquadramento por sentido. Cada sentido é opcional: o que falta segue pelas regras de cada tipo.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamFramings {
    /// Cliente para dispositivo (os pedidos, quando o dispositivo é o servidor).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to_device: Option<StreamFraming>,
    /// Dispositivo para cliente (as respostas).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_device: Option<StreamFraming>,
}

impl StreamFramings {
    pub(crate) fn validate(&self) -> Result<(), SpecError> {
        if let Some(framing) = &self.to_device {
            framing.validate("to_device")?;
        }
        if let Some(framing) = &self.from_device {
            framing.validate("from_device")?;
        }
        Ok(())
    }

    /// Nenhum sentido com enquadramento declarado.
    pub fn is_empty(&self) -> bool {
        self.to_device.is_none() && self.from_device.is_none()
    }
}
