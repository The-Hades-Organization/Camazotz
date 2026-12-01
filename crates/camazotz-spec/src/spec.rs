use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::actions::MessageActions;
use crate::body::{JsonClass, MessageBody};
use crate::data::{DataModel, DataRef, DataTarget};
use crate::error::SpecError;
use crate::fidelity::FidelityLevel;
use crate::field::{ChecksumAlgorithm, Field, FieldRule, MAX_WIDTH_SOURCE_BYTES};
use crate::framing::StreamFramings;
use crate::message::{Direction, MessageRole, MessageType};
use crate::overrides::{Override, OverrideAction};
use crate::protocol::Protocol;
use crate::selector::TypeSelectors;
use crate::sensitive::SensitiveMark;
use crate::states::StateMachine;
use crate::timing::TimingModel;

/// Versão do esquema do arquivo. Mudança incompatível sobe o número; acrescentar campo opcional ou variante não sobe.
pub const SCHEMA_VERSION: u32 = 1;

/// A especificação inteira: o arquivo que todas as saídas do Camazotz leem.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Spec {
    /// Primeiro campo do arquivo, para um leitor checar a versão antes de interpretar o resto.
    pub schema_version: u32,
    pub protocol: Protocol,
    pub messages: Vec<MessageType>,
    /// Máquina de estados da conversa; ausente em especificações sem ela (o simulador responde então tipo a tipo).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub states: Option<StateMachine>,
    /// Corpos estruturados dos tipos (hoje JSON por caminho); ausente quando nenhum tipo traz corpo estruturado.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bodies: Vec<MessageBody>,
    /// Estruturas aninhadas (blocos tag-comprimento-valor, listas de registros) dos tipos; ausente quando nenhum campo
    /// tem estrutura interna. Um leitor que não a conhece trata o campo como ele está em `fields`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub structures: Vec<crate::structure::Structure>,
    /// Campos marcados como sensíveis (credenciais, seriais, MACs, IPs): `mask` e o relatório não mostram os valores.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sensitive: Vec<SensitiveMark>,
    /// Modelo de tempo (intervalos, tempo de resposta, silêncio antes do fechamento, reconexão); ausente quando a
    /// captura não tem horários.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timing: Option<TimingModel>,
    /// Dados com estado (N3): leituras, escritas e a ligação entre o campo escrito e o lido; ausente quando a captura
    /// não mostra escrita que mude uma leitura posterior.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<DataModel>,
    /// Ações do operador em que cada tipo apareceu (só em gravações do `relay` com marcas); ausente quando não há.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<MessageActions>,
    /// Ajustes do humano (renomear, juntar, dividir, reclassificar campos) que o `infer` reaplica na reanálise; ausente
    /// quando ninguém corrigiu a inferência.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub overrides: Vec<Override>,
    /// Campos que determinam a resposta de cada tipo de pedido (o caminho do recurso pedido, por exemplo); ausente
    /// quando nenhum campo seleciona a resposta.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub selectors: Vec<TypeSelectors>,
    /// Chave de tipo por nó TLV de segundo nível, nos tipos de pedido que dividem a tag externa e não têm assinatura
    /// própria, e na resposta comum a vários deles; ausente quando nenhum tipo precisa dela.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tlv_keys: Vec<crate::tlv_key::TlvTypeKey>,
    /// Subchave pelo corpo XML, nos tipos de pedido que dividem a chave textual; ausente quando nenhum tipo a divide.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub body_keys: Vec<crate::body_key::BodyKey>,
    /// Enquadramento por sentido quando os tipos sozinhos não dizem onde cada mensagem termina (bloco de cabeçalhos
    /// de texto com corpo de tamanho declarado); ausente quando cada tipo traz o seu tamanho ou marcadores.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub framing: Option<StreamFramings>,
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
            states: None,
            bodies: Vec::new(),
            structures: Vec::new(),
            sensitive: Vec::new(),
            timing: None,
            data: None,
            actions: Vec::new(),
            overrides: Vec::new(),
            selectors: Vec::new(),
            tlv_keys: Vec::new(),
            body_keys: Vec::new(),
            framing: None,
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
        if let Some(decryption) = &self.protocol.decryption {
            decryption.validate()?;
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
        if let Some(states) = &self.states {
            states.validate(&self.messages)?;
        }
        validate_bodies(&self.bodies, &self.messages)?;
        crate::structure::validate(&self.structures, &self.messages)?;
        crate::selector::validate(&self.selectors, &self.messages, &self.bodies)?;
        crate::tlv_key::validate(&self.tlv_keys, &self.messages, &self.structures)?;
        crate::body_key::validate(&self.body_keys, &self.messages)?;
        for mark in &self.sensitive {
            let known = self
                .messages
                .iter()
                .find(|message| message.id == mark.message)
                .is_some_and(|message| message.fields.iter().any(|field| field.name == mark.field));
            if !known {
                return Err(invalid(format!(
                    "sensitive mark names `{}.{}`, which is not a field of the specification",
                    mark.message, mark.field
                )));
            }
        }
        if let Some(timing) = &self.timing {
            timing.validate(|id| ids.contains(id))?;
        }
        if let Some(data) = &self.data {
            validate_data(data, &self.messages, &self.bodies, &self.structures)?;
        }
        validate_actions(&self.actions, &ids)?;
        validate_overrides(&self.overrides)?;
        if let Some(framing) = &self.framing {
            framing.validate()?;
        }
        Ok(())
    }
}

fn validate_actions(actions: &[MessageActions], ids: &HashSet<&str>) -> Result<(), SpecError> {
    let mut seen = HashSet::new();
    for entry in actions {
        if !ids.contains(entry.message.as_str()) {
            return Err(invalid(format!(
                "actions name `{}`, which is not a message type of the specification",
                entry.message
            )));
        }
        if !seen.insert(entry.message.as_str()) {
            return Err(invalid(format!("actions repeat the message type `{}`", entry.message)));
        }
        if entry.actions.is_empty() || entry.actions.iter().any(String::is_empty) {
            return Err(invalid(format!(
                "actions of `{}` must be non-empty names",
                entry.message
            )));
        }
    }
    Ok(())
}

/// Um ajuste pode apontar um tipo ou campo que a reanálise já não produz (o `infer` avisa), então só a forma é conferida.
fn validate_overrides(overrides: &[Override]) -> Result<(), SpecError> {
    for (index, entry) in overrides.iter().enumerate() {
        let malformed = match &entry.action {
            OverrideAction::Rename { name } => name.is_empty(),
            OverrideAction::Resize { width } => *width == 0,
            OverrideAction::Split { at } => *at == 0,
            OverrideAction::SetClass { .. } | OverrideAction::Merge | OverrideAction::SetJsonClass { .. } => false,
        };
        if entry.message.is_empty() || malformed {
            return Err(invalid(format!(
                "override {index} is malformed (empty name, type or zero width)"
            )));
        }
    }
    Ok(())
}

fn invalid(reason: String) -> SpecError {
    SpecError::Invalid(reason)
}

/// `width_from` cita um campo anterior de largura fixa, lido como inteiro, e não convive com `delimiter`.
fn validate_width_from(message: &MessageType, index: usize, source: usize) -> Result<(), SpecError> {
    let (id, field) = (&message.id, &message.fields[index]);
    let reason = if field.delimiter.is_some() {
        "has both `delimiter` and `width_from`"
    } else if source >= index {
        "has a `width_from` that is not an earlier field"
    } else if message.fields[source].is_variable() || message.fields[source].width > MAX_WIDTH_SOURCE_BYTES {
        "has a `width_from` that is not a fixed field of at most 8 bytes"
    } else {
        return Ok(());
    };
    Err(invalid(format!("`{id}`: field `{}` {reason}", field.name)))
}

/// `responds_to_also` só existe numa resposta que já tem `responds_to`, e cita tipos de pedido que existem, do sentido
/// oposto ao da resposta, sem repetir o principal nem a si mesma.
fn validate_responds_to_also(message: &MessageType, all: &[MessageType]) -> Result<(), SpecError> {
    let id = &message.id;
    if message.responds_to_also.is_empty() {
        return Ok(());
    }
    if message.role != MessageRole::Response {
        return Err(invalid(format!("`{id}` has `responds_to_also` but is not a response")));
    }
    if message.responds_to.is_none() {
        return Err(invalid(format!("`{id}` has `responds_to_also` but no `responds_to`")));
    }
    let mut seen: HashSet<&str> = message.responds_to.as_deref().into_iter().collect();
    for target in &message.responds_to_also {
        let Some(request) = all.iter().find(|candidate| candidate.id == *target) else {
            return Err(invalid(format!(
                "`{id}` also responds to unknown message type `{target}`"
            )));
        };
        if request.role != MessageRole::Request || request.direction == message.direction {
            return Err(invalid(format!(
                "`{id}` also responds to `{target}`, which is not a request in the opposite direction"
            )));
        }
        if !seen.insert(target.as_str()) {
            return Err(invalid(format!(
                "`{id}` lists `{target}` more than once among the requests it answers"
            )));
        }
    }
    Ok(())
}

/// `answered_opcodes` só existe num pedido com opcode de máscara, e cada valor tem de bater com o valor do opcode sob a
/// máscara, senão o tipo nunca o veria.
fn validate_answered_opcodes(message: &MessageType) -> Result<(), SpecError> {
    let id = &message.id;
    if message.answered_opcodes.is_empty() {
        return Ok(());
    }
    if message.role != MessageRole::Request {
        return Err(invalid(format!("`{id}` has `answered_opcodes` but is not a request")));
    }
    let Some(opcode) = message.opcode.filter(|opcode| opcode.mask.is_some()) else {
        return Err(invalid(format!("`{id}` has `answered_opcodes` but no masked opcode")));
    };
    let mask = opcode.mask.unwrap_or(u64::MAX);
    if let Some(value) = message
        .answered_opcodes
        .iter()
        .find(|value| **value & mask != opcode.value)
    {
        return Err(invalid(format!(
            "`{id}` lists answered opcode {value:#x}, which the type's opcode does not match"
        )));
    }
    Ok(())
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
    validate_responds_to_also(message, all)?;
    validate_answered_opcodes(message)?;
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
    if let Some(segmentation) = &message.segmentation {
        segmentation.validate(id, &message.fields)?;
    }
    for (index, field) in message.fields.iter().enumerate() {
        if let Some(source) = field.width_from {
            validate_width_from(message, index, source)?;
        }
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
            // O eco aponta para um campo do pedido a que o tipo responde; com vários pedidos, o campo existe em todos.
            let mut sources = message
                .request_ids()
                .map(|target| all.iter().find(|candidate| candidate.id == target))
                .peekable();
            let present = sources.peek().is_some()
                && sources.all(|source| source.is_some_and(|request| echo.request_field < request.fields.len()));
            if !present {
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

/// Confere que cada corpo aponta para um campo que existe e que os caminhos e referências dele se leem.
fn validate_bodies(bodies: &[MessageBody], messages: &[MessageType]) -> Result<(), SpecError> {
    let mut seen = HashSet::new();
    for body in bodies {
        let id = &body.message;
        let Some(message) = messages.iter().find(|candidate| &candidate.id == id) else {
            return Err(invalid(format!("body of unknown message type `{id}`")));
        };
        if body.field >= message.fields.len() {
            return Err(invalid(format!(
                "body of `{id}` points at field {} that does not exist",
                body.field
            )));
        }
        if !seen.insert((id.as_str(), body.field)) {
            return Err(invalid(format!("`{id}` has two bodies in field {}", body.field)));
        }
        let mut paths = HashSet::new();
        for field in body.schema.json_fields() {
            if !(field.path == "$" || field.path.starts_with("$.") || field.path.starts_with("$[")) {
                return Err(invalid(format!(
                    "body of `{id}` has the malformed path `{}`",
                    field.path
                )));
            }
            if !paths.insert(field.path.as_str()) {
                return Err(invalid(format!("body of `{id}` lists the path `{}` twice", field.path)));
            }
            if let JsonClass::TimestampOffset { offset_from, .. } = &field.semantics {
                let base = body
                    .schema
                    .json_fields()
                    .iter()
                    .find(|other| &other.path == offset_from);
                if !matches!(base.map(|other| &other.semantics), Some(JsonClass::Timestamp { .. })) {
                    return Err(invalid(format!(
                        "body path `{id}` `{}` is offset from `{offset_from}`, which is not a timestamp path of the same body",
                        field.path
                    )));
                }
            }
            if let JsonClass::Echo { request_path } = &field.semantics
                && (message.responds_to.is_none() || request_path.is_empty())
            {
                return Err(invalid(format!(
                    "body path `{id}` `{}` echoes a request but `{id}` answers none",
                    field.path
                )));
            }
        }
    }
    Ok(())
}

/// Cada referência de `data` aponta para um tipo, campo ou caminho que existe; a escrita é pedido e a leitura, resposta.
fn validate_data(
    data: &DataModel,
    messages: &[MessageType],
    bodies: &[MessageBody],
    structures: &[crate::structure::Structure],
) -> Result<(), SpecError> {
    let check = |reference: &DataRef, role: MessageRole| -> Result<(), SpecError> {
        let id = &reference.message;
        let Some(message) = messages.iter().find(|candidate| &candidate.id == id) else {
            return Err(invalid(format!("data section names unknown message type `{id}`")));
        };
        if message.role != role {
            return Err(invalid(format!("data section uses `{id}` with the wrong role")));
        }
        match &reference.target {
            DataTarget::Field { index } if *index >= message.fields.len() => Err(invalid(format!(
                "data section points at field {index} of `{id}`, which does not exist"
            ))),
            DataTarget::Json { path } => {
                let known = bodies
                    .iter()
                    .filter(|body| &body.message == id)
                    .any(|body| body.schema.json_fields().iter().any(|field| &field.path == path));
                if known {
                    Ok(())
                } else {
                    Err(invalid(format!(
                        "data section points at path `{path}` of `{id}`, which is not in its body"
                    )))
                }
            }
            DataTarget::Tlv { path } => {
                let known = structures
                    .iter()
                    .filter(|structure| &structure.message == id)
                    .any(|structure| {
                        matches!(&structure.shape, crate::structure::StructureShape::Tlv { nodes, .. }
                        if nodes.iter().any(|node| &node.path == path))
                    });
                if known {
                    Ok(())
                } else {
                    Err(invalid(format!(
                        "data section points at node `{path}` of `{id}`, which is not in its structures"
                    )))
                }
            }
            DataTarget::Field { .. } => Ok(()),
        }
    };
    for link in &data.links {
        check(&link.write, MessageRole::Request)?;
        check(&link.read, MessageRole::Response)?;
    }
    for access in &data.access {
        if !messages.iter().any(|message| message.id == access.message) {
            return Err(invalid(format!(
                "data section classifies unknown message type `{}`",
                access.message
            )));
        }
    }
    Ok(())
}
