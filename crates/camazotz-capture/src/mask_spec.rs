//! Máscara de uma especificação: os campos marcados (`Spec::sensitive` e os `tipo.campo` do arquivo de máscara) têm
//! os valores constantes e as variantes trocados pelos mesmos fictícios que a captura recebe, e os valores originais
//! viram regras de busca para mascarar a captura onde quer que apareçam.

use camazotz_spec::{NodeClass, SemanticClass, SensitiveKind, SensitiveMark, Spec, StructureShape};

use crate::mask::Masker;
use crate::mask_rules::MaskRules;

/// Campos marcados pela especificação e pelo arquivo de máscara, com a classe de cada um.
fn marked(spec: &Spec, rules: &MaskRules) -> Vec<(String, String, SensitiveKind)> {
    let mut marked: Vec<(String, String, SensitiveKind)> = spec
        .sensitive
        .iter()
        .filter(|mark| mark.path.is_none())
        .map(|mark| (mark.message.clone(), mark.field.clone(), mark.kind))
        .collect();
    for reference in rules.fields() {
        if !marked
            .iter()
            .any(|(message, field, _)| *message == reference.message && *field == reference.field)
        {
            marked.push((
                reference.message.clone(),
                reference.field.clone(),
                SensitiveKind::Custom,
            ));
        }
    }
    marked
}

/// Registra no mascarador os valores constantes e variantes dos campos marcados, para a captura ser mascarada por
/// valor. Valores curtos demais ficam de fora (`MIN_LITERAL_LEN`). Devolve quantos valores entraram.
pub fn register_field_literals(spec: &Spec, rules: &MaskRules, masker: &mut Masker) -> usize {
    let mut added = 0;
    for (message, field, kind) in marked(spec, rules) {
        for value in field_values(spec, &message, &field) {
            if masker.add_literal(kind, value) {
                added += 1;
            }
        }
    }
    for mark in &spec.sensitive {
        for value in leaf_values(spec, mark) {
            if masker.add_literal(mark.kind, &value) {
                added += 1;
            }
        }
    }
    added
}

/// Os valores que a especificação guarda da folha marcada: os do nó e as ocorrências dentro das constantes e variantes
/// do campo que contém a estrutura.
fn leaf_values(spec: &Spec, mark: &SensitiveMark) -> Vec<Vec<u8>> {
    let mut found = Vec::new();
    for message in spec.messages.iter().filter(|message| message.id == mark.message) {
        for structure in spec.structures.iter().filter(|found| found.message == message.id) {
            let (StructureShape::Tlv { nodes, .. }, Some(field)) =
                (&structure.shape, message.fields.get(structure.field))
            else {
                continue;
            };
            if field.name != mark.field {
                continue;
            }
            for node in nodes.iter().filter(|node| mark.path.as_ref() == Some(&node.path)) {
                match &node.class {
                    Some(NodeClass::Constant { value }) => found.push(value.clone()),
                    Some(NodeClass::Enumeration { values }) => found.extend(values.iter().cloned()),
                    _ => {}
                }
            }
            for region in field_values(spec, &mark.message, &mark.field) {
                for span in mark
                    .leaf_spans(structure, region)
                    .into_iter()
                    .flat_map(|leaf| leaf.values)
                {
                    found.push(region[span].to_vec());
                }
            }
        }
    }
    found
}

/// Troca por fictícios os valores das folhas marcadas, nos nós e nas constantes do campo, sem mexer nos cabeçalhos dos
/// blocos. Devolve quantos valores foram trocados.
fn mask_leaves(spec: &mut Spec, masker: &mut Masker) -> usize {
    let mut changed = 0;
    let mut mask = |value: &mut [u8], kind: SensitiveKind| {
        let before = value.to_vec();
        masker.mask_whole(value, kind);
        changed += usize::from(*value != *before);
    };
    for mark in spec.sensitive.iter().filter(|mark| mark.path.is_some()) {
        for message in spec.messages.iter_mut().filter(|message| message.id == mark.message) {
            for structure in spec.structures.iter_mut().filter(|found| found.message == message.id) {
                let Some(field) = message.fields.get_mut(structure.field) else {
                    continue;
                };
                if field.name != mark.field {
                    continue;
                }
                let regions: Vec<&mut Vec<u8>> = match &mut field.semantics {
                    SemanticClass::Constant { value } => vec![value],
                    SemanticClass::Variants { values } => values.iter_mut().collect(),
                    _ => Vec::new(),
                };
                for region in regions {
                    for span in mark
                        .leaf_spans(structure, region)
                        .into_iter()
                        .flat_map(|leaf| leaf.values)
                    {
                        mask(&mut region[span], mark.kind);
                    }
                }
                let StructureShape::Tlv { nodes, .. } = &mut structure.shape else {
                    continue;
                };
                for node in nodes.iter_mut().filter(|node| mark.path.as_ref() == Some(&node.path)) {
                    match &mut node.class {
                        Some(NodeClass::Constant { value }) => mask(value, mark.kind),
                        Some(NodeClass::Enumeration { values }) => {
                            values.iter_mut().for_each(|value| mask(value, mark.kind));
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    changed
}

fn field_values<'a>(spec: &'a Spec, message: &str, field: &str) -> Vec<&'a [u8]> {
    let found = spec
        .messages
        .iter()
        .filter(|candidate| candidate.id == message)
        .flat_map(|candidate| candidate.fields.iter())
        .find(|candidate| candidate.name == field);
    match found.map(|field| &field.semantics) {
        Some(SemanticClass::Constant { value }) => vec![value.as_slice()],
        Some(SemanticClass::Variants { values }) => values.iter().map(Vec::as_slice).collect(),
        _ => Vec::new(),
    }
}

/// Troca os valores constantes e variantes dos campos marcados por fictícios, e passa os detectores sobre os demais
/// valores guardados. Devolve quantos valores foram trocados.
pub fn mask_spec(spec: &mut Spec, rules: &MaskRules, masker: &mut Masker) -> usize {
    let marks = marked(spec, rules);
    // As folhas antes das constantes: os detectores abaixo passam sobre valores que já saíram mascarados.
    let mut changed = mask_leaves(spec, masker);
    for message in &mut spec.messages {
        for field in &mut message.fields {
            let kind = marks
                .iter()
                .find(|(id, name, _)| *id == message.id && *name == field.name)
                .map(|(_, _, kind)| *kind);
            let values: Vec<&mut Vec<u8>> = match &mut field.semantics {
                SemanticClass::Constant { value } => vec![value],
                SemanticClass::Variants { values } => values.iter_mut().collect(),
                _ => continue,
            };
            for value in values {
                let before = value.clone();
                match kind {
                    Some(kind) => masker.mask_whole(value, kind),
                    None => masker.mask_in_place(value),
                }
                if *value != before {
                    changed += 1;
                }
            }
        }
    }
    changed
}

#[cfg(test)]
mod tests {
    use super::*;
    use camazotz_spec::{Confidence, Direction, Endianness, Field, MessageRole, MessageType, Protocol, Transport};

    fn field(name: &str, semantics: SemanticClass) -> Field {
        Field {
            name: name.to_string(),
            offset: 0,
            width: 8,
            endianness: Endianness::Big,
            semantics,
            confidence: Confidence::new(1.0).unwrap(),
            evidence: Vec::new(),
            rule: None,
            delimiter: None,
            width_from: None,
        }
    }

    fn spec() -> Spec {
        let mut spec = Spec::new(Protocol {
            name: "synthetic".to_string(),
            transport: Transport::Tcp,
            device_role: camazotz_spec::DeviceRole::Server,
            port: None,
            decryption: None,
        });
        spec.messages.push(MessageType {
            id: "ident".to_string(),
            opcode: None,
            type_key: None,
            direction: Direction::DeviceToClient,
            role: MessageRole::Response,
            responds_to: None,
            responds_to_also: Vec::new(),
            answered_opcodes: Vec::new(),
            fidelity: None,
            segmentation: None,
            initiative: None,
            fields: vec![
                field(
                    "serial",
                    SemanticClass::Constant {
                        value: b"SN123456".to_vec(),
                    },
                ),
                field(
                    "mode",
                    SemanticClass::Constant {
                        value: b"fastmode".to_vec(),
                    },
                ),
                field(
                    "note",
                    SemanticClass::Constant {
                        value: b"at 00:11:22:33:44:55".to_vec(),
                    },
                ),
            ],
        });
        spec.sensitive.push(SensitiveMark {
            message: "ident".to_string(),
            field: "serial".to_string(),
            kind: SensitiveKind::Serial,
            path: None,
        });
        spec
    }

    fn constant(spec: &Spec, index: usize) -> Vec<u8> {
        match &spec.messages[0].fields[index].semantics {
            SemanticClass::Constant { value } => value.clone(),
            _ => unreachable!(),
        }
    }

    #[test]
    fn marked_field_and_detected_values_are_masked_and_others_stay() {
        let mut spec = spec();
        let mut masker = Masker::new(MaskRules::builtin(), 3);
        let changed = mask_spec(&mut spec, &MaskRules::builtin(), &mut masker);
        assert_eq!(changed, 2);
        assert_ne!(constant(&spec, 0), b"SN123456");
        assert_eq!(constant(&spec, 0).len(), 8);
        assert_eq!(constant(&spec, 1), b"fastmode");
        assert!(constant(&spec, 2).starts_with(b"at "));
        assert_ne!(constant(&spec, 2), b"at 00:11:22:33:44:55");
    }

    #[test]
    fn spec_and_capture_get_the_same_fictitious() {
        let mut masked = spec();
        let mut masker = Masker::new(MaskRules::builtin(), 3);
        register_field_literals(&masked, &MaskRules::builtin(), &mut masker);
        let mut capture_bytes = b"id: SN123456\r\n".to_vec();
        masker.mask_in_place(&mut capture_bytes);
        mask_spec(&mut masked, &MaskRules::builtin(), &mut masker);
        assert_eq!(&capture_bytes[4..12], constant(&masked, 0).as_slice());
    }

    #[test]
    fn the_mask_file_can_mark_a_field() {
        let mut rules = MaskRules::builtin();
        rules.add_file("ident.mode\n").unwrap();
        let mut spec = spec();
        mask_spec(&mut spec, &rules, &mut Masker::new(rules.clone(), 3));
        assert_ne!(constant(&spec, 1), b"fastmode");
    }
}
