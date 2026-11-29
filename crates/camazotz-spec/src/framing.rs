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
}

impl StreamFraming {
    fn validate(&self, direction: &str) -> Result<(), SpecError> {
        match self {
            Self::HeaderBlock {
                length_header: Some(name),
            } => {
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
            Self::HeaderBlock { length_header: None } => Ok(()),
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
