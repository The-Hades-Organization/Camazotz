//! Aplicação dos ajustes do humano (`Spec::overrides`) sobre uma especificação recém-inferida.
//!
//! Cada ajuste vale sobre o layout que os anteriores deixaram, na ordem da lista: é a ordem em que a revisão os
//! gravou. A chave do campo é estável (deslocamento, índice de token ou caminho JSON); um ajuste que não casa mais
//! com nada vira aviso e fica na lista, para não se perder quando a captura é parcial. Cada ajuste é atômico: se o
//! resultado não valida, a especificação fica como estava.

use std::fmt;

use camazotz_spec::{
    Confidence, DataTarget, Field, FieldRule, MessageType, Override, OverrideAction, OverrideTarget, SemanticClass,
    Spec, SpecError,
};

/// Confiança de um campo que o humano decidiu.
const HUMAN_CONFIDENCE: f64 = 1.0;

/// Por que um ajuste não se aplicou.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OverrideError {
    /// A especificação não tem o tipo.
    UnknownMessage(String),
    /// Nenhum campo do tipo tem a chave.
    NoMatch(String),
    /// A operação não vale para este campo (largura variável, vizinho que não encaixa, nome repetido...).
    Rejected(String),
}

impl fmt::Display for OverrideError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownMessage(id) => write!(f, "message type `{id}` no longer exists"),
            Self::NoMatch(key) => write!(f, "no field matches {key}"),
            Self::Rejected(reason) => f.write_str(reason),
        }
    }
}

impl std::error::Error for OverrideError {}

impl From<SpecError> for OverrideError {
    fn from(err: SpecError) -> Self {
        Self::Rejected(format!("the result would not be a valid specification: {err}"))
    }
}

/// Aviso de um ajuste que não se aplicou: a posição na lista e o motivo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverrideWarning {
    pub index: usize,
    pub message: String,
    pub reason: OverrideError,
}

impl fmt::Display for OverrideWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "override {} on `{}` was not applied: {}",
            self.index, self.message, self.reason
        )
    }
}

/// Aplica a lista, guarda-a em `spec.overrides` (inclusive os que não casaram) e devolve os avisos.
pub fn apply_overrides(spec: &mut Spec, overrides: &[Override]) -> Vec<OverrideWarning> {
    let mut warnings = Vec::new();
    for (index, entry) in overrides.iter().enumerate() {
        if let Err(reason) = apply_override(spec, entry) {
            warnings.push(OverrideWarning {
                index,
                message: entry.message.clone(),
                reason,
            });
        }
    }
    spec.overrides = overrides.to_vec();
    warnings
}

/// Aplica um ajuste. Não o guarda em `spec.overrides`: quem revisa decide a lista; [`apply_overrides`] guarda a inteira.
pub fn apply_override(spec: &mut Spec, entry: &Override) -> Result<(), OverrideError> {
    let mut edited = spec.clone();
    match &entry.target {
        OverrideTarget::JsonPath { path } => apply_json(&mut edited, entry, path)?,
        OverrideTarget::Offset { .. } | OverrideTarget::Token { .. } => apply_field(&mut edited, entry)?,
    }
    edited.validate()?;
    *spec = edited;
    Ok(())
}

fn key_text(target: &OverrideTarget) -> String {
    match target {
        OverrideTarget::Offset { offset } => format!("offset {offset}"),
        OverrideTarget::Token { index } => format!("token {index}"),
        OverrideTarget::JsonPath { path } => format!("path `{path}`"),
    }
}

fn locate(message: &MessageType, target: &OverrideTarget) -> Option<usize> {
    match target {
        OverrideTarget::Offset { offset } => message.fields.iter().position(|field| field.offset == *offset),
        OverrideTarget::Token { index } => (*index < message.fields.len()).then_some(*index),
        OverrideTarget::JsonPath { .. } => None,
    }
}

fn human(confidence: f64) -> Result<Confidence, OverrideError> {
    Confidence::new(confidence).map_err(OverrideError::Rejected)
}

fn rejected<T>(reason: &str) -> Result<T, OverrideError> {
    Err(OverrideError::Rejected(reason.to_owned()))
}

fn apply_json(spec: &mut Spec, entry: &Override, path: &str) -> Result<(), OverrideError> {
    let OverrideAction::SetJsonClass { semantics } = &entry.action else {
        return rejected("only `set_json_class` applies to a JSON path");
    };
    if !spec.messages.iter().any(|message| message.id == entry.message) {
        return Err(OverrideError::UnknownMessage(entry.message.clone()));
    }
    let field = spec
        .bodies
        .iter_mut()
        .filter(|body| body.message == entry.message)
        .find_map(|body| {
            body.schema
                .json_fields_mut()
                .iter_mut()
                .find(|field| field.path == path)
        })
        .ok_or_else(|| OverrideError::NoMatch(key_text(&entry.target)))?;
    field.semantics = semantics.clone();
    field.confidence = human(HUMAN_CONFIDENCE)?;
    Ok(())
}

fn apply_field(spec: &mut Spec, entry: &Override) -> Result<(), OverrideError> {
    let message_index = spec
        .messages
        .iter()
        .position(|message| message.id == entry.message)
        .ok_or_else(|| OverrideError::UnknownMessage(entry.message.clone()))?;
    let position = locate(&spec.messages[message_index], &entry.target)
        .ok_or_else(|| OverrideError::NoMatch(key_text(&entry.target)))?;
    match &entry.action {
        OverrideAction::Rename { name } => rename(spec, message_index, position, name),
        OverrideAction::SetClass { semantics, rule } => {
            let field = &mut spec.messages[message_index].fields[position];
            field.semantics = semantics.clone();
            field.rule = *rule;
            field.confidence = human(HUMAN_CONFIDENCE)?;
            Ok(())
        }
        OverrideAction::Resize { width } => resize(&mut spec.messages[message_index], position, *width),
        OverrideAction::Merge => merge(spec, message_index, position),
        OverrideAction::Split { at } => split(spec, message_index, position, *at),
        OverrideAction::SetJsonClass { .. } => rejected("`set_json_class` needs a JSON path"),
    }
}

fn rename(spec: &mut Spec, message_index: usize, position: usize, name: &str) -> Result<(), OverrideError> {
    let message = &mut spec.messages[message_index];
    if message
        .fields
        .iter()
        .enumerate()
        .any(|(other, field)| other != position && field.name == name)
    {
        return rejected(&format!("`{}` already has a field named `{name}`", message.id));
    }
    let old = std::mem::replace(&mut message.fields[position].name, name.to_owned());
    let id = message.id.clone();
    for mark in spec
        .sensitive
        .iter_mut()
        .filter(|mark| mark.message == id && mark.field == old)
    {
        mark.field = name.to_owned();
    }
    Ok(())
}

/// A classe e a regra de um campo foram inferidas sobre a largura e os limites antigos: depois de um ajuste de forma
/// ficam `unknown`, e o humano decide de novo.
fn stale(field: &mut Field) {
    field.semantics = SemanticClass::Unknown;
    field.rule = None;
}

fn fixed(fields: &[Field], position: usize, what: &str) -> Result<(), OverrideError> {
    let field = &fields[position];
    if field.is_variable() {
        return rejected(&format!(
            "`{}` has a variable width; {what} only applies to fixed-width fields",
            field.name
        ));
    }
    if fields.iter().any(|other| other.width_from == Some(position)) {
        return rejected(&format!(
            "`{}` gives the width of another field; {what} would change its meaning",
            field.name
        ));
    }
    Ok(())
}

fn resize(message: &mut MessageType, position: usize, width: usize) -> Result<(), OverrideError> {
    if width == 0 {
        return rejected("a field cannot have zero width");
    }
    fixed(&message.fields, position, "resize")?;
    let (offset, old_width) = (message.fields[position].offset, message.fields[position].width);
    if position + 1 < message.fields.len() {
        fixed(&message.fields, position + 1, "resize")?;
    }
    if let Some(next) = message.fields.get_mut(position + 1) {
        if offset + old_width != next.offset {
            return rejected("the next field does not start where this one ends");
        }
        let end = next.offset + next.width;
        if offset + width >= end {
            return rejected("the new width would swallow the next field; use merge");
        }
        next.offset = offset + width;
        next.width = end - next.offset;
        stale(next);
    }
    let field = &mut message.fields[position];
    field.width = width;
    stale(field);
    Ok(())
}

/// Corrige as referências por posição de campo (corpos, ligações de dados e ecos de outros tipos) depois que a lista
/// de campos do tipo `id` mudou: `remap` leva a posição antiga na nova.
fn remap_references(spec: &mut Spec, id: &str, remap: impl Fn(usize) -> usize) {
    for body in spec.bodies.iter_mut().filter(|body| body.message == id) {
        body.field = remap(body.field);
    }
    if let Some(data) = spec.data.as_mut() {
        for reference in data.links.iter_mut().flat_map(|link| [&mut link.write, &mut link.read]) {
            if let (true, DataTarget::Field { index }) = (reference.message == id, &mut reference.target) {
                *index = remap(*index);
            }
        }
    }
    for message in spec.messages.iter_mut().filter(|message| message.id == id) {
        for field in &mut message.fields {
            field.width_from = field.width_from.map(&remap);
        }
    }
    for response in spec.messages.iter_mut().filter(|message| message.answers(id)) {
        for field in &mut response.fields {
            if let Some(FieldRule::Echo(echo)) = field.rule.as_mut() {
                echo.request_field = remap(echo.request_field);
            }
        }
    }
}

fn holds_body(spec: &Spec, id: &str, position: usize) -> bool {
    spec.bodies
        .iter()
        .any(|body| body.message == id && body.field == position)
}

fn merge(spec: &mut Spec, message_index: usize, position: usize) -> Result<(), OverrideError> {
    let id = spec.messages[message_index].id.clone();
    let fields = &spec.messages[message_index].fields;
    let Some(second) = fields.get(position + 1) else {
        return rejected("there is no next field to merge with");
    };
    let first = &fields[position];
    fixed(fields, position, "merge")?;
    fixed(fields, position + 1, "merge")?;
    if first.offset + first.width != second.offset {
        return rejected("the next field does not start where this one ends");
    }
    if holds_body(spec, &id, position) || holds_body(spec, &id, position + 1) {
        return rejected("a field that holds a structured body cannot be merged");
    }
    let mut evidence = [first.evidence.as_slice(), second.evidence.as_slice()].concat();
    evidence.sort_unstable();
    evidence.dedup();
    let confidence = human(first.confidence.get().min(second.confidence.get()))?;
    let width = first.width + second.width;

    let fields = &mut spec.messages[message_index].fields;
    fields.remove(position + 1);
    let merged = &mut fields[position];
    merged.width = width;
    merged.evidence = evidence;
    merged.confidence = confidence;
    stale(merged);
    remap_references(spec, &id, |index| if index > position { index - 1 } else { index });
    Ok(())
}

fn split(spec: &mut Spec, message_index: usize, position: usize, at: usize) -> Result<(), OverrideError> {
    let id = spec.messages[message_index].id.clone();
    let field = &spec.messages[message_index].fields[position];
    fixed(&spec.messages[message_index].fields, position, "split")?;
    if at == 0 || at >= field.width {
        return rejected(&format!(
            "`{}` has {} bytes; split at 1 to {}",
            field.name,
            field.width,
            field.width - 1
        ));
    }
    if holds_body(spec, &id, position) {
        return rejected("a field that holds a structured body cannot be split");
    }
    let mut tail = field.clone();
    tail.offset += at;
    tail.width -= at;
    tail.name = unique_name(&spec.messages[message_index], &format!("{}_b", field.name));

    let fields = &mut spec.messages[message_index].fields;
    fields[position].width = at;
    stale(&mut fields[position]);
    stale(&mut tail);
    fields.insert(position + 1, tail);
    remap_references(spec, &id, |index| if index > position { index + 1 } else { index });
    Ok(())
}

fn unique_name(message: &MessageType, wanted: &str) -> String {
    let taken = |name: &str| message.fields.iter().any(|field| field.name == name);
    let mut name = wanted.to_owned();
    let mut suffix = 2;
    while taken(&name) {
        name = format!("{wanted}{suffix}");
        suffix += 1;
    }
    name
}

#[cfg(test)]
mod tests {
    use camazotz_spec::{
        BodySchema, DataLink, DataModel, DataRef, DeviceRole, Direction, EchoRule, Endianness, MessageBody,
        MessageRole, Protocol, SensitiveKind, SensitiveMark, Transport,
    };

    use super::*;

    fn field(name: &str, offset: usize, width: usize) -> Field {
        Field {
            name: name.to_owned(),
            offset,
            width,
            endianness: Endianness::Big,
            semantics: SemanticClass::Counter,
            confidence: Confidence::new(0.6).expect("valid"),
            evidence: vec![1, 3],
            rule: None,
            delimiter: None,
            width_from: None,
        }
    }

    fn message(id: &str, role: MessageRole, fields: Vec<Field>) -> MessageType {
        MessageType {
            id: id.to_owned(),
            opcode: None,
            type_key: None,
            direction: if role == MessageRole::Request {
                Direction::ClientToDevice
            } else {
                Direction::DeviceToClient
            },
            role,
            responds_to: (role == MessageRole::Response).then(|| "req".to_owned()),
            responds_to_also: Vec::new(),
            answered_opcodes: Vec::new(),
            fidelity: None,
            segmentation: None,
            initiative: None,
            fields,
        }
    }

    /// Pedido `req` com campos de 1, 1, 2 e 4 bytes e resposta `resp` que repete o campo 3 do pedido.
    fn spec() -> Spec {
        let mut spec = Spec::new(Protocol {
            name: "synthetic".to_owned(),
            transport: Transport::Udp,
            device_role: DeviceRole::Server,
            port: None,
            decryption: None,
        });
        spec.messages.push(message(
            "req",
            MessageRole::Request,
            vec![field("a", 0, 1), field("b", 1, 1), field("c", 2, 2), field("d", 4, 4)],
        ));
        let mut echo = field("e", 0, 4);
        echo.semantics = SemanticClass::Echo;
        echo.rule = Some(FieldRule::Echo(EchoRule { request_field: 3 }));
        spec.messages.push(message("resp", MessageRole::Response, vec![echo]));
        spec
    }

    fn at(offset: usize, action: OverrideAction) -> Override {
        Override {
            message: "req".to_owned(),
            target: OverrideTarget::Offset { offset },
            action,
        }
    }

    fn names(spec: &Spec) -> Vec<&str> {
        spec.messages[0]
            .fields
            .iter()
            .map(|field| field.name.as_str())
            .collect()
    }

    #[test]
    fn rename_changes_the_name_and_follows_the_sensitive_mark() {
        let mut spec = spec();
        spec.sensitive.push(SensitiveMark {
            message: "req".to_owned(),
            field: "c".to_owned(),
            kind: SensitiveKind::Serial,
            path: None,
        });
        let rename = OverrideAction::Rename {
            name: "unit".to_owned(),
        };
        apply_override(&mut spec, &at(2, rename)).expect("applies");
        assert_eq!(names(&spec), ["a", "b", "unit", "d"]);
        assert_eq!(spec.sensitive[0].field, "unit");
    }

    #[test]
    fn rename_to_a_name_already_in_the_type_is_rejected_and_changes_nothing() {
        let mut spec = spec();
        let before = spec.clone();
        let rename = OverrideAction::Rename { name: "a".to_owned() };
        let err = apply_override(&mut spec, &at(2, rename)).expect_err("duplicate name");
        assert!(matches!(err, OverrideError::Rejected(_)), "{err}");
        assert_eq!(spec, before);
    }

    #[test]
    fn set_class_replaces_class_and_rule_and_trusts_the_human() {
        let mut spec = spec();
        let action = OverrideAction::SetClass {
            semantics: SemanticClass::Volatile,
            rule: None,
        };
        apply_override(&mut spec, &at(4, action)).expect("applies");
        let changed = &spec.messages[0].fields[3];
        assert_eq!(changed.semantics, SemanticClass::Volatile);
        assert!((changed.confidence.get() - 1.0).abs() < f64::EPSILON);
        assert_eq!(changed.evidence, vec![1, 3], "the evidence stays");
    }

    #[test]
    fn merge_joins_two_adjacent_fields_into_an_unclassified_one() {
        let mut spec = spec();
        apply_override(&mut spec, &at(0, OverrideAction::Merge)).expect("applies");
        let merged = &spec.messages[0].fields[0];
        assert_eq!((merged.offset, merged.width), (0, 2));
        assert_eq!(merged.semantics, SemanticClass::Unknown);
        assert_eq!(spec.messages[0].fields.len(), 3);
        assert!(
            (merged.confidence.get() - 0.6).abs() < f64::EPSILON,
            "the lower of the two"
        );
    }

    #[test]
    fn merge_fixes_the_references_by_field_position() {
        let mut spec = spec();
        spec.bodies.push(MessageBody {
            message: "req".to_owned(),
            field: 3,
            schema: BodySchema::Json { fields: vec![] },
        });
        spec.data = Some(DataModel {
            access: vec![],
            links: vec![DataLink {
                write: DataRef {
                    message: "req".to_owned(),
                    target: DataTarget::Field { index: 2 },
                },
                read: DataRef {
                    message: "resp".to_owned(),
                    target: DataTarget::Field { index: 0 },
                },
                confidence: Confidence::new(0.9).expect("valid"),
                evidence: vec![],
            }],
        });
        apply_override(&mut spec, &at(0, OverrideAction::Merge)).expect("applies");
        assert_eq!(spec.bodies[0].field, 2);
        assert_eq!(
            spec.data.as_ref().expect("data").links[0].write.target,
            DataTarget::Field { index: 1 }
        );
        let echo = spec.messages[1].fields[0].rule;
        assert_eq!(echo, Some(FieldRule::Echo(EchoRule { request_field: 2 })));
    }

    #[test]
    fn split_makes_two_fields_and_shifts_the_references_after_it() {
        let mut spec = spec();
        apply_override(&mut spec, &at(2, OverrideAction::Split { at: 1 })).expect("applies");
        let fields = &spec.messages[0].fields;
        let layout: Vec<_> = fields.iter().map(|field| (field.offset, field.width)).collect();
        assert_eq!(layout, [(0, 1), (1, 1), (2, 1), (3, 1), (4, 4)]);
        assert_eq!(fields[3].name, "c_b");
        assert_eq!(fields[2].semantics, SemanticClass::Unknown);
        let echo = spec.messages[1].fields[0].rule;
        assert_eq!(echo, Some(FieldRule::Echo(EchoRule { request_field: 4 })));
    }

    #[test]
    fn split_outside_the_field_is_rejected() {
        for at in [0, 2, 9] {
            let mut spec = spec();
            let err = apply_override(&mut spec, &at_split(at)).expect_err("out of range");
            assert!(matches!(err, OverrideError::Rejected(_)), "at {at}: {err}");
        }
    }

    fn at_split(at: usize) -> Override {
        at_offset(2, OverrideAction::Split { at })
    }

    fn at_offset(offset: usize, action: OverrideAction) -> Override {
        at(offset, action)
    }

    #[test]
    fn resize_moves_the_boundary_with_the_next_field() {
        let mut spec = spec();
        apply_override(&mut spec, &at(2, OverrideAction::Resize { width: 3 })).expect("applies");
        let layout: Vec<_> = spec.messages[0]
            .fields
            .iter()
            .map(|field| (field.offset, field.width))
            .collect();
        assert_eq!(layout, [(0, 1), (1, 1), (2, 3), (5, 3)]);
    }

    #[test]
    fn resize_that_swallows_the_next_field_is_rejected() {
        let mut spec = spec();
        let err = apply_override(&mut spec, &at(2, OverrideAction::Resize { width: 6 })).expect_err("swallows");
        assert!(matches!(err, OverrideError::Rejected(_)), "{err}");
    }

    #[test]
    fn a_variable_width_field_accepts_class_and_name_but_not_a_change_of_shape() {
        let mut spec = spec();
        spec.messages[0].fields[0].delimiter = Some(0);
        for action in [
            OverrideAction::Merge,
            OverrideAction::Split { at: 1 },
            OverrideAction::Resize { width: 2 },
        ] {
            let err = apply_override(&mut spec, &at(0, action)).expect_err("variable width");
            assert!(matches!(err, OverrideError::Rejected(_)), "{err}");
        }
        let rename = OverrideAction::Rename {
            name: "token".to_owned(),
        };
        apply_override(&mut spec, &at(0, rename)).expect("rename is fine");
    }

    #[test]
    fn a_field_that_gives_a_width_does_not_change_shape() {
        let mut spec = spec();
        spec.messages[0].fields[3].width_from = Some(2);
        let before = spec.clone();
        for action in [
            OverrideAction::Merge,
            OverrideAction::Split { at: 1 },
            OverrideAction::Resize { width: 1 },
        ] {
            let err = apply_override(&mut spec, &at(2, action)).expect_err("width source");
            assert!(matches!(err, OverrideError::Rejected(_)), "{err}");
        }
        assert_eq!(spec, before);
    }

    #[test]
    fn a_merge_before_a_sized_field_shifts_its_width_from() {
        let mut spec = spec();
        spec.messages[0].fields[3].width_from = Some(2);
        apply_override(&mut spec, &at(0, OverrideAction::Merge)).expect("applies");
        assert_eq!(spec.messages[0].fields[2].width_from, Some(1));
    }

    #[test]
    fn a_token_key_finds_the_field_by_position() {
        let mut spec = spec();
        let ov = Override {
            message: "req".to_owned(),
            target: OverrideTarget::Token { index: 1 },
            action: OverrideAction::Rename {
                name: "second".to_owned(),
            },
        };
        apply_override(&mut spec, &ov).expect("applies");
        assert_eq!(names(&spec), ["a", "second", "c", "d"]);
    }

    #[test]
    fn overrides_apply_in_order_each_on_the_layout_the_previous_left() {
        let mut spec = spec();
        let list = [
            at(0, OverrideAction::Merge),
            at(
                0,
                OverrideAction::Rename {
                    name: "head".to_owned(),
                },
            ),
            at(2, OverrideAction::Split { at: 1 }),
        ];
        let warnings = apply_overrides(&mut spec, &list);
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(names(&spec), ["head", "c", "c_b", "d"]);
        assert_eq!(spec.overrides, list);
    }

    #[test]
    fn an_override_that_no_longer_matches_warns_and_stays_in_the_list() {
        let mut spec = spec();
        let before = spec.messages.clone();
        let gone = Override {
            message: "removed".to_owned(),
            target: OverrideTarget::Offset { offset: 0 },
            action: OverrideAction::Merge,
        };
        let moved = at(3, OverrideAction::Rename { name: "x".to_owned() });
        let warnings = apply_overrides(&mut spec, &[gone.clone(), moved.clone()]);
        assert_eq!(warnings.len(), 2);
        assert!(matches!(warnings[0].reason, OverrideError::UnknownMessage(_)));
        assert!(matches!(warnings[1].reason, OverrideError::NoMatch(_)));
        assert_eq!(spec.messages, before);
        assert_eq!(spec.overrides, [gone, moved]);
    }

    #[test]
    fn a_json_path_override_changes_the_class_of_the_path() {
        use camazotz_spec::{JsonClass, JsonField, JsonType};

        let mut spec = spec();
        spec.bodies.push(MessageBody {
            message: "req".to_owned(),
            field: 3,
            schema: BodySchema::Json {
                fields: vec![JsonField {
                    path: "$.t".to_owned(),
                    json_type: JsonType::Integer,
                    optional: false,
                    range: None,
                    length: None,
                    semantics: JsonClass::Counter { step: None },
                    confidence: Confidence::new(0.7).expect("valid"),
                    evidence: vec![],
                }],
            },
        });
        let ov = Override {
            message: "req".to_owned(),
            target: OverrideTarget::JsonPath { path: "$.t".to_owned() },
            action: OverrideAction::SetJsonClass {
                semantics: JsonClass::Volatile,
            },
        };
        apply_override(&mut spec, &ov).expect("applies");
        let changed = &spec.bodies[0].schema.json_fields()[0];
        assert_eq!(changed.semantics, JsonClass::Volatile);
        let missing = Override {
            target: OverrideTarget::JsonPath {
                path: "$.nope".to_owned(),
            },
            ..ov
        };
        assert!(matches!(
            apply_override(&mut spec, &missing),
            Err(OverrideError::NoMatch(_))
        ));
    }
}
