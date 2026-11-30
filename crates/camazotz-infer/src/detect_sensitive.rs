//! Marcação de campos sensíveis da especificação: credenciais, seriais, MACs e endereços IP. Cada regra é
//! conservadora na direção de mascarar a mais (uma marca a mais só esconde um valor; uma a menos vaza).
//!
//! Regras, em ordem: o conteúdo constante do campo é um MAC ou IP; o nome do campo contém uma chave conhecida; o campo
//! vem logo depois de um campo constante que termina numa chave (`user=`, `PASS `, `"token":`); uma resposta de
//! identificação traz uma constante alfanumérica com letras e dígitos (cara de número de série).
//!
//! As folhas de uma estrutura TLV seguem as mesmas regras, menos a do nome (folha não tem nome); a chave é a folha
//! constante anterior no mesmo bloco.

use camazotz_capture::{key_kind, value_kind};
use camazotz_spec::{
    Direction, Field, MessageRole, MessageType, NodeClass, SemanticClass, SensitiveKind, SensitiveMark, Spec,
    StructureNode, StructureShape, parent_path,
};

/// Faixa de tamanho de uma constante com cara de número de série.
const SERIAL_LEN: std::ops::RangeInclusive<usize> = 6..=32;

/// Marcas que a especificação ainda não tem, na ordem dos tipos e dos campos.
pub fn detect_sensitive(spec: &Spec) -> Vec<SensitiveMark> {
    let mut marks = Vec::new();
    for message in &spec.messages {
        for (index, field) in message.fields.iter().enumerate() {
            let Some(kind) = classify(message, index, field) else {
                continue;
            };
            push_new(
                &mut marks,
                spec,
                SensitiveMark {
                    message: message.id.clone(),
                    field: field.name.clone(),
                    kind,
                    path: None,
                },
            );
        }
        for structure in spec.structures.iter().filter(|found| found.message == message.id) {
            let (StructureShape::Tlv { nodes, .. }, Some(field)) =
                (&structure.shape, message.fields.get(structure.field))
            else {
                continue;
            };
            for (index, node) in nodes.iter().enumerate().filter(|(_, node)| !node.constructed) {
                let Some(kind) = classify_leaf(message, &nodes[..index], node) else {
                    continue;
                };
                push_new(
                    &mut marks,
                    spec,
                    SensitiveMark {
                        message: message.id.clone(),
                        field: field.name.clone(),
                        kind,
                        path: Some(node.path.clone()),
                    },
                );
            }
        }
    }
    marks
}

fn push_new(marks: &mut Vec<SensitiveMark>, spec: &Spec, found: SensitiveMark) {
    let known = spec
        .sensitive
        .iter()
        .any(|mark| mark.message == found.message && mark.field == found.field && mark.path == found.path);
    if !known {
        marks.push(found);
    }
}

fn node_values(node: &StructureNode) -> Vec<&[u8]> {
    match &node.class {
        Some(NodeClass::Constant { value }) => vec![value.as_slice()],
        Some(NodeClass::Enumeration { values }) => values.iter().map(Vec::as_slice).collect(),
        _ => Vec::new(),
    }
}

fn classify_leaf(message: &MessageType, before: &[StructureNode], node: &StructureNode) -> Option<SensitiveKind> {
    if matches!(node.class, Some(NodeClass::Counter | NodeClass::Echo { .. })) {
        return None;
    }
    let parent = parent_path(&node.path);
    let previous = before.iter().rev().find(|other| parent_path(&other.path) == parent);
    node_values(node)
        .into_iter()
        .find_map(value_kind)
        .or_else(|| match previous.and_then(|other| other.class.as_ref()) {
            Some(NodeClass::Constant { value }) => key_before(value).or_else(|| key_kind(value)),
            _ => None,
        })
        .or_else(|| match &node.class {
            Some(NodeClass::Constant { value }) => serial_shaped(message, value),
            _ => None,
        })
}

/// Acrescenta à especificação as marcas detectadas e devolve quantas entraram.
pub fn mark_sensitive(spec: &mut Spec) -> usize {
    let marks = detect_sensitive(spec);
    let added = marks.len();
    spec.sensitive.extend(marks);
    added
}

fn values(field: &Field) -> Vec<&[u8]> {
    match &field.semantics {
        SemanticClass::Constant { value } => vec![value.as_slice()],
        SemanticClass::Variants { values } => values.iter().map(Vec::as_slice).collect(),
        _ => Vec::new(),
    }
}

fn classify(message: &MessageType, index: usize, field: &Field) -> Option<SensitiveKind> {
    if matches!(
        field.semantics,
        SemanticClass::Size | SemanticClass::Counter | SemanticClass::Timestamp | SemanticClass::Echo
    ) {
        return None;
    }
    values(field)
        .into_iter()
        .find_map(value_kind)
        .or_else(|| key_kind(field.name.as_bytes()))
        .or_else(|| after_key(message, index))
        .or_else(|| looks_like_serial(message, field))
}

/// O campo anterior é uma constante que termina numa chave (`user=`, `PASS `, `"token":`).
fn after_key(message: &MessageType, index: usize) -> Option<SensitiveKind> {
    let previous = message.fields.get(index.checked_sub(1)?)?;
    let SemanticClass::Constant { value } = &previous.semantics else {
        return None;
    };
    key_before(value)
}

/// A chave em que o texto termina, descontada a pontuação que a separa do valor.
fn key_before(value: &[u8]) -> Option<SensitiveKind> {
    let trimmed = value
        .iter()
        .rposition(|byte| !matches!(byte, b'=' | b':' | b' ' | b'\t' | b'"' | b'\'' | 0))
        .map(|last| &value[..=last])?;
    let start = trimmed
        .iter()
        .rposition(|byte| !(byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')))
        .map_or(0, |at| at + 1);
    key_kind(&trimmed[start..])
}

fn looks_like_serial(message: &MessageType, field: &Field) -> Option<SensitiveKind> {
    let SemanticClass::Constant { value } = &field.semantics else {
        return None;
    };
    serial_shaped(message, value)
}

fn serial_shaped(message: &MessageType, value: &[u8]) -> Option<SensitiveKind> {
    let response = message.role == MessageRole::Response || message.direction == Direction::DeviceToClient;
    let alphanumeric = value.iter().all(u8::is_ascii_alphanumeric);
    let mixed = value.iter().any(u8::is_ascii_alphabetic) && value.iter().any(u8::is_ascii_digit);
    (response && alphanumeric && mixed && SERIAL_LEN.contains(&value.len())).then_some(SensitiveKind::Serial)
}

#[cfg(test)]
mod tests {
    use super::*;
    use camazotz_spec::{Confidence, DeviceRole, Endianness, Protocol, Transport};

    fn field(name: &str, semantics: SemanticClass) -> Field {
        Field {
            name: name.to_string(),
            offset: 0,
            width: 4,
            endianness: Endianness::Big,
            semantics,
            confidence: Confidence::new(1.0).unwrap(),
            evidence: Vec::new(),
            rule: None,
            delimiter: None,
            width_from: None,
        }
    }

    fn constant(name: &str, value: &[u8]) -> Field {
        field(name, SemanticClass::Constant { value: value.to_vec() })
    }

    fn spec(direction: Direction, role: MessageRole, fields: Vec<Field>) -> Spec {
        let mut spec = Spec::new(Protocol {
            name: "synthetic".to_string(),
            transport: Transport::Tcp,
            device_role: DeviceRole::Server,
            port: None,
            decryption: None,
        });
        spec.messages.push(MessageType {
            id: "m1".to_string(),
            opcode: None,
            type_key: None,
            direction,
            role,
            responds_to: None,
            responds_to_also: Vec::new(),
            answered_opcodes: Vec::new(),
            fidelity: None,
            segmentation: None,
            initiative: None,
            fields,
        });
        spec
    }

    fn kinds(spec: &Spec) -> Vec<(String, SensitiveKind)> {
        detect_sensitive(spec)
            .into_iter()
            .map(|mark| (mark.field, mark.kind))
            .collect()
    }

    #[test]
    fn mac_and_ip_by_content() {
        let spec = spec(
            Direction::DeviceToClient,
            MessageRole::Response,
            vec![
                constant("a", b"00:11:22:33:44:55"),
                constant("b", b"192.0.2.9"),
                constant("c", b"hello"),
            ],
        );
        assert_eq!(
            kinds(&spec),
            vec![
                ("a".to_string(), SensitiveKind::Mac),
                ("b".to_string(), SensitiveKind::Ip)
            ]
        );
    }

    #[test]
    fn value_after_a_key_field() {
        let spec = spec(
            Direction::ClientToDevice,
            MessageRole::Request,
            vec![
                constant("k", b"user="),
                field("v", SemanticClass::Volatile),
                constant("k2", b"&password:"),
                field("v2", SemanticClass::Unknown),
            ],
        );
        assert_eq!(
            kinds(&spec),
            vec![
                ("v".to_string(), SensitiveKind::Credential),
                ("v2".to_string(), SensitiveKind::Credential)
            ]
        );
    }

    #[test]
    fn field_name_with_a_key() {
        let spec = spec(
            Direction::ClientToDevice,
            MessageRole::Request,
            vec![
                field("api_token", SemanticClass::Unknown),
                field("monkey", SemanticClass::Unknown),
            ],
        );
        assert_eq!(kinds(&spec), vec![("api_token".to_string(), SensitiveKind::Credential)]);
    }

    #[test]
    fn serial_in_a_response_only() {
        let response = spec(
            Direction::DeviceToClient,
            MessageRole::Response,
            vec![constant("id", b"AB12CD34EF")],
        );
        assert_eq!(kinds(&response), vec![("id".to_string(), SensitiveKind::Serial)]);
        let request = spec(
            Direction::ClientToDevice,
            MessageRole::Request,
            vec![constant("id", b"AB12CD34EF")],
        );
        assert!(kinds(&request).is_empty());
        let word = spec(
            Direction::DeviceToClient,
            MessageRole::Response,
            vec![constant("id", b"fastmode")],
        );
        assert!(kinds(&word).is_empty());
    }

    #[test]
    fn marks_already_present_are_not_repeated() {
        let mut spec = spec(
            Direction::DeviceToClient,
            MessageRole::Response,
            vec![constant("id", b"AB12CD34EF")],
        );
        assert_eq!(mark_sensitive(&mut spec), 1);
        assert_eq!(mark_sensitive(&mut spec), 0);
        assert!(spec.validate().is_ok());
    }
}
