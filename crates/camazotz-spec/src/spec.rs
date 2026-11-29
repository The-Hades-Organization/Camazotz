use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::error::SpecError;
use crate::fidelity::FidelityLevel;
use crate::field::{ChecksumAlgorithm, Field, FieldRule};
use crate::message::{Direction, MessageRole, MessageType};
use crate::protocol::Protocol;

/// Versão do esquema do arquivo. Mudança incompatível sobe o número; acrescentar campo opcional ou variante não sobe.
pub const SCHEMA_VERSION: u32 = 1;

/// A especificação inteira: o arquivo que todas as saídas do Camazotz leem.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Spec {
    /// Primeiro campo do arquivo, para um leitor checar a versão antes de interpretar o resto.
    pub schema_version: u32,
    pub protocol: Protocol,
    pub messages: Vec<MessageType>,
}

/// Só a versão, lida antes do resto: um arquivo de esquema futuro pode ter forma que este modelo não entende, e o erro
/// certo nesse caso é a versão, não um campo faltando.
#[derive(Deserialize)]
struct VersionProbe {
    schema_version: u32,
}

impl Spec {
    /// Uma especificação vazia na versão de esquema atual.
    pub fn new(protocol: Protocol) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            protocol,
            messages: Vec::new(),
        }
    }

    /// Lê e valida uma especificação em JSON.
    pub fn from_json(text: &str) -> Result<Self, SpecError> {
        let probe: VersionProbe = serde_json::from_str(text)?;
        if probe.schema_version != SCHEMA_VERSION {
            return Err(SpecError::UnsupportedSchemaVersion {
                found: probe.schema_version,
                supported: SCHEMA_VERSION,
            });
        }
        let spec: Self = serde_json::from_str(text)?;
        spec.validate()?;
        Ok(spec)
    }

    /// Serializa em JSON indentado, depois de validar, para nunca gravar um arquivo que não se lê de volta.
    pub fn to_json(&self) -> Result<String, SpecError> {
        self.validate()?;
        Ok(serde_json::to_string_pretty(self)?)
    }

    /// Confere as regras que o JSON sozinho não expressa.
    pub fn validate(&self) -> Result<(), SpecError> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(SpecError::UnsupportedSchemaVersion {
                found: self.schema_version,
                supported: SCHEMA_VERSION,
            });
        }
        let mut ids = HashSet::new();
        for message in &self.messages {
            if !ids.insert(message.id.as_str()) {
                return Err(invalid(format!("duplicate message type id `{}`", message.id)));
            }
        }
        for message in &self.messages {
            validate_message(message, &ids, &self.messages)?;
        }
        Ok(())
    }
}

fn invalid(reason: String) -> SpecError {
    SpecError::Invalid(reason)
}

fn validate_message(message: &MessageType, ids: &HashSet<&str>, all: &[MessageType]) -> Result<(), SpecError> {
    let id = &message.id;
    if let Some(target) = &message.responds_to {
        if message.role != MessageRole::Response {
            return Err(invalid(format!("`{id}` has `responds_to` but is not a response")));
        }
        if !ids.contains(target.as_str()) {
            return Err(invalid(format!("`{id}` responds to unknown message type `{target}`")));
        }
    }
    if let Some(fidelity) = message.fidelity {
        if message.role != MessageRole::Response {
            return Err(invalid(format!("`{id}` has a fidelity record but is not a response")));
        }
        if fidelity.fallback_reason.is_some() && fidelity.level != FidelityLevel::Replay {
            return Err(invalid(format!(
                "`{id}` has a fallback reason at a level other than replay"
            )));
        }
    }
    if message.initiative.is_some() && message.direction != Direction::DeviceToClient {
        return Err(invalid(format!(
            "`{id}` has an initiative but is not sent by the device"
        )));
    }
    for field in &message.fields {
        let name = &field.name;
        if field.width == 0 {
            return Err(invalid(format!("field `{id}.{name}` has zero width")));
        }
        if field.offset.checked_add(field.width).is_none() {
            return Err(invalid(format!(
                "field `{id}.{name}` overflows the message offset range"
            )));
        }
        if let Some(FieldRule::Echo(echo)) = field.rule {
            // O eco aponta para um campo do pedido a que o tipo responde.
            let source = message
                .responds_to
                .as_deref()
                .and_then(|target| all.iter().find(|candidate| candidate.id == target));
            if !source.is_some_and(|request| echo.request_field < request.fields.len()) {
                return Err(invalid(format!(
                    "field `{id}.{name}` echoes request field {} that does not exist",
                    echo.request_field
                )));
            }
        }
        if let Some(FieldRule::Checksum(rule)) = field.rule {
            validate_checksum(id, field, &rule.algorithm)?;
        }
    }
    Ok(())
}

/// O algoritmo precisa ter largura suportada e igual à do campo que ele preenche.
fn validate_checksum(id: &str, field: &Field, algorithm: &ChecksumAlgorithm) -> Result<(), SpecError> {
    let name = &field.name;
    let supported = match *algorithm {
        ChecksumAlgorithm::Sum { bits } | ChecksumAlgorithm::TwosComplementSum { bits } => matches!(bits, 8 | 16),
        ChecksumAlgorithm::Xor => true,
        ChecksumAlgorithm::Crc(params) => matches!(params.width, 16 | 32),
    };
    if !supported {
        return Err(invalid(format!(
            "field `{id}.{name}` has a checksum width that is not supported"
        )));
    }
    if algorithm.width() != field.width {
        return Err(invalid(format!(
            "field `{id}.{name}` has width {} but its checksum is {} bytes wide",
            field.width,
            algorithm.width()
        )));
    }
    Ok(())
}
