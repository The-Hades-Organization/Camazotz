//! Visão comum dos tipos de mensagem para os geradores de Kaitai, de crate nom e de gramática de fuzz: os campos na
//! ordem do fio, o que cada um é (constante, número, texto, token delimitado, bytes), os trechos medidos por um campo
//! de tamanho e o que a especificação não deixa descrever com segurança.

use std::collections::HashSet;

use camazotz_spec::{
    ChecksumPosition, Endianness, Field, FieldRule, MessageBody, MessageType, SemanticClass, SensitiveKind, SizeRule,
    SizeSpan, Spec, StringEncoding, Structure,
};

/// O que um gerador de texto entrega: arquivos e quantas partes da especificação ficaram só como documentação.
#[derive(Debug)]
pub struct Emitted {
    pub files: Vec<crate::simulator::GeneratedFile>,
    /// Regras de campo que o formato de saída não expressa e que ficam em comentário ou como valor aleatório.
    pub rules_kept: usize,
    /// Máquinas de estados que ficam só em comentário.
    pub machines_kept: usize,
}

/// Largura mínima de um número escrito em dígitos decimais ASCII (a mesma do simulador).
pub(crate) const MIN_DECIMAL_TEXT_WIDTH: usize = 3;
/// Maior largura de número decimal que cabe em 64 bits.
const MAX_DECIMAL_TEXT_WIDTH: usize = 19;

/// Palavras que não servem de identificador em Rust nem em Kaitai.
const RESERVED: [&str; 38] = [
    "as", "break", "const", "continue", "crate", "else", "enum", "extern", "false", "fn", "for", "if", "impl", "in",
    "let", "loop", "match", "mod", "move", "mut", "pub", "ref", "return", "self", "static", "struct", "super", "trait",
    "true", "type", "unsafe", "use", "where", "while", "async", "await", "dyn", "id",
];

/// O que o campo é no fio.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Kind {
    /// Valor fixo e público: o campo todo.
    Constant(Vec<u8>),
    /// Inteiro binário de 1, 2, 4 ou 8 bytes.
    Number,
    /// Inteiro escrito em dígitos decimais ASCII de largura fixa.
    DecimalText,
    /// Texto de largura fixa.
    Text(StringEncoding),
    /// Token que termina antes do byte delimitador (o byte pertence ao campo seguinte).
    Delimited(u8),
    /// Bytes de largura fixa.
    Bytes,
}

/// Um campo no layout, com o nome que os geradores usam.
#[derive(Debug, Clone)]
pub(crate) struct FieldStep<'a> {
    /// Posição na lista de campos do tipo.
    pub index: usize,
    /// Identificador `[a-z][a-z0-9_]*`, único no tipo.
    pub name: String,
    pub field: &'a Field,
    pub kind: Kind,
    pub sensitive: Option<SensitiveKind>,
    /// Campo de tamanho que mede este campo (`next_field`).
    pub measured_by: Option<(usize, SizeRule)>,
}

impl FieldStep<'_> {
    pub(crate) fn width(&self) -> usize {
        self.field.width
    }

    pub(crate) fn endianness(&self) -> Endianness {
        self.field.endianness
    }
}

/// Trecho depois de um campo de tamanho, que o valor do campo mede.
#[derive(Debug, Clone)]
pub(crate) struct Window<'a> {
    /// Posição do campo de tamanho na lista de campos do tipo.
    pub size_field: usize,
    /// Nome do campo de tamanho.
    pub size_name: String,
    pub rule: SizeRule,
    /// Bytes antes do trecho (o fim do campo de tamanho).
    pub consumed: usize,
    pub steps: Vec<Step<'a>>,
}

/// Um passo do layout, na ordem do fio.
#[derive(Debug, Clone)]
pub(crate) enum Step<'a> {
    /// Bytes que a especificação não descreve antes do primeiro campo.
    Lead(usize),
    Field(FieldStep<'a>),
    Window(Window<'a>),
    /// Estrutura aninhada: ocupa o resto da mensagem (ou do trecho).
    Structure(FieldStep<'a>, &'a Structure),
    /// Corpo JSON: ocupa o resto da mensagem (ou do trecho).
    Body(FieldStep<'a>, &'a MessageBody),
    /// O resto da mensagem, sem descrição.
    Rest,
}

/// O layout de um tipo de mensagem.
#[derive(Debug, Clone)]
pub(crate) struct Layout<'a> {
    pub message: &'a MessageType,
    /// Identificador do tipo, único na especificação.
    pub ident: String,
    pub steps: Vec<Step<'a>>,
    /// Campos que ficam só na documentação: depois da primeira lacuna, depois de uma estrutura ou sobrepostos.
    pub omitted: Vec<&'a Field>,
    /// Tipo de protocolo texto: chave textual e nenhum opcode.
    pub textual: bool,
}

impl<'a> Layout<'a> {
    /// Todos os campos do layout, dentro das janelas, na ordem do fio.
    pub(crate) fn fields(&self) -> Vec<&FieldStep<'a>> {
        fn collect<'s, 'a>(steps: &'s [Step<'a>], out: &mut Vec<&'s FieldStep<'a>>) {
            for step in steps {
                match step {
                    Step::Field(field) | Step::Structure(field, _) | Step::Body(field, _) => out.push(field),
                    Step::Window(window) => collect(&window.steps, out),
                    Step::Lead(_) | Step::Rest => {}
                }
            }
        }
        let mut out = Vec::new();
        collect(&self.steps, &mut out);
        out
    }
}

/// Identificador `[a-z][a-z0-9_]*`: minúsculas, `_` no lugar do resto, prefixo `f_` quando começa por dígito ou é
/// palavra reservada.
pub(crate) fn snake(text: &str) -> String {
    let mut out = String::new();
    for character in text.chars() {
        if character.is_ascii_alphanumeric() {
            out.push(character.to_ascii_lowercase());
        } else if !out.ends_with('_') {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('_');
    if trimmed.is_empty() || trimmed.starts_with(|c: char| c.is_ascii_digit()) || RESERVED.contains(&trimmed) {
        format!("f_{trimmed}").trim_end_matches('_').to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Acrescenta `_2`, `_3`... até o nome não colidir com os já usados.
pub(crate) fn unique(base: String, used: &mut HashSet<String>) -> String {
    let mut name = base.clone();
    let mut n = 2;
    while !used.insert(name.clone()) {
        name = format!("{base}_{n}");
        n += 1;
    }
    name
}

/// Largura de um inteiro binário que as linguagens de destino leem direto.
pub(crate) fn is_number_width(width: usize) -> bool {
    matches!(width, 1 | 2 | 4 | 8)
}

fn is_textual(message: &MessageType) -> bool {
    message.opcode.is_none() && message.type_key.is_some()
}

pub(crate) fn classify(field: &Field, textual: bool, sensitive: Option<SensitiveKind>) -> Kind {
    if let Some(delimiter) = field.delimiter {
        return Kind::Delimited(delimiter);
    }
    if sensitive.is_none()
        && let SemanticClass::Constant { value } = &field.semantics
        && value.len() >= field.width
        && field.width > 0
    {
        return Kind::Constant(value[..field.width].to_vec());
    }
    match &field.semantics {
        SemanticClass::String { encoding } => return Kind::Text(*encoding),
        SemanticClass::Timestamp if textual || !is_number_width(field.width) => {
            return Kind::Text(StringEncoding::Ascii);
        }
        SemanticClass::Size | SemanticClass::Counter
            if textual && (MIN_DECIMAL_TEXT_WIDTH..=MAX_DECIMAL_TEXT_WIDTH).contains(&field.width) =>
        {
            return Kind::DecimalText;
        }
        _ => {}
    }
    if is_number_width(field.width) {
        Kind::Number
    } else {
        Kind::Bytes
    }
}

/// Os layouts de todos os tipos da especificação, na ordem dela.
pub(crate) fn layouts(spec: &Spec) -> Vec<Layout<'_>> {
    let mut used = HashSet::new();
    spec.messages
        .iter()
        .map(|message| build(spec, message, unique(snake(&message.id), &mut used)))
        .collect()
}

fn build<'a>(spec: &'a Spec, message: &'a MessageType, ident: String) -> Layout<'a> {
    let textual = is_textual(message);
    let mut sorted: Vec<usize> = (0..message.fields.len()).collect();
    sorted.sort_by_key(|index| message.fields[*index].offset);
    let structure = spec.structures.iter().find(|candidate| candidate.message == message.id);
    let body = spec.bodies.iter().find(|candidate| candidate.message == message.id);

    let mut used = HashSet::new();
    let mut omitted = Vec::new();
    let mut steps = Vec::new();
    let mut end = sorted.first().map_or(0, |index| message.fields[*index].offset);
    if end > 0 {
        steps.push(Step::Lead(end));
    }
    let mut closed = false;
    for index in sorted {
        let field = &message.fields[index];
        // Sobreposto não entra; depois de uma lacuna os deslocamentos são os da mensagem mais longa do alinhamento
        // (a mesma regra do casamento do simulador), então nada dali em diante entra.
        if closed || field.offset < end {
            omitted.push(field);
            continue;
        }
        if field.offset > end {
            omitted.push(field);
            closed = true;
            continue;
        }
        let sensitive = spec
            .sensitive
            .iter()
            .find(|mark| mark.message == message.id && mark.field == field.name)
            .map(|mark| mark.kind);
        let step = FieldStep {
            index,
            name: unique(snake(&field.name), &mut used),
            field,
            kind: classify(field, textual, sensitive),
            sensitive,
            measured_by: None,
        };
        end = field.offset + field.width;
        if let Some(structure) = structure.filter(|structure| structure.field == index) {
            steps.push(Step::Structure(step, structure));
            closed = true;
        } else if let Some(body) = body.filter(|body| body.field == index) {
            steps.push(Step::Body(step, body));
            closed = true;
        } else {
            steps.push(Step::Field(step));
        }
    }
    if !matches!(steps.last(), Some(Step::Structure(..) | Step::Body(..))) {
        steps.push(Step::Rest);
    }
    mark_measured(&mut steps);
    let steps = open_window(steps);
    Layout {
        message,
        ident,
        steps,
        omitted,
        textual,
    }
}

/// `next_field`: o campo seguinte ao de tamanho passa a ser medido por ele.
fn mark_measured(steps: &mut [Step<'_>]) {
    for position in 0..steps.len().saturating_sub(1) {
        let (head, tail) = steps.split_at_mut(position + 1);
        let (Step::Field(size), Some(Step::Field(next))) = (&head[position], tail.first_mut()) else {
            continue;
        };
        let Some(FieldRule::Size(rule)) = size.field.rule else {
            continue;
        };
        let measurable = matches!(next.kind, Kind::Bytes | Kind::Text(_));
        if rule.span == SizeSpan::NextField && size.kind == Kind::Number && size.sensitive.is_none() && measurable {
            next.measured_by = Some((size.index, rule));
        }
    }
}

/// O primeiro campo de tamanho de `after_field` ou `whole_message` abre uma janela com o que vem depois. Só vale
/// quando nada de largura variável o precede (o fim do campo é então um deslocamento fixo).
fn open_window(mut steps: Vec<Step<'_>>) -> Vec<Step<'_>> {
    let position = steps.iter().position(|step| match step {
        Step::Field(field) => {
            matches!(
                field.field.rule,
                Some(FieldRule::Size(SizeRule {
                    span: SizeSpan::AfterField | SizeSpan::WholeMessage,
                    scale: 1..,
                    ..
                }))
            ) && field.kind == Kind::Number
                && field.sensitive.is_none()
        }
        _ => false,
    });
    let Some(position) = position else { return steps };
    let variable_before = steps[..position].iter().any(|step| {
        matches!(
            step,
            Step::Field(FieldStep {
                kind: Kind::Delimited(_),
                ..
            }) | Step::Field(FieldStep {
                measured_by: Some(_),
                ..
            })
        )
    });
    if variable_before {
        return steps;
    }
    let rest = steps.split_off(position + 1);
    let Some(Step::Field(size)) = steps.last() else {
        return steps;
    };
    let Some(FieldRule::Size(rule)) = size.field.rule else {
        return steps;
    };
    let window = Window {
        size_field: size.index,
        size_name: size.name.clone(),
        rule,
        consumed: size.field.offset + size.field.width,
        steps: rest,
    };
    steps.push(Step::Window(window));
    steps
}

/// Ordem dos bytes de um valor numérico para a língua de destino: `true` quando é big endian.
pub(crate) fn is_big(endianness: Endianness) -> bool {
    endianness == Endianness::Big
}

/// Descrição curta do que o campo é além do tipo no fio; vai para comentário de documentação.
pub(crate) fn describe(spec: &Spec, layout: &Layout<'_>, step: &FieldStep<'_>) -> Option<String> {
    if let Some(kind) = step.sensitive {
        return Some(format!("masked ({})", kind.as_str()));
    }
    let field = step.field;
    match (&field.semantics, field.rule) {
        (SemanticClass::Counter, Some(FieldRule::Counter(rule))) => {
            let mut text = match rule.step {
                Some(step) => format!("counter, step {step}"),
                None => "counter, step varies".to_owned(),
            };
            if let Some(wrap) = rule.wrap {
                text.push_str(&format!(", wraps at {wrap}"));
            }
            if rule.shared_across_types {
                text.push_str(", shared across types");
            }
            Some(text)
        }
        (SemanticClass::Counter, _) => Some("counter".to_owned()),
        (SemanticClass::Echo, rule) => {
            let source = match rule {
                Some(FieldRule::Echo(echo)) => request_field_name(spec, layout.message, echo.request_field),
                _ => None,
            };
            Some(match source {
                Some(name) => format!("echo of the request field `{name}`"),
                None => "echo of a request field".to_owned(),
            })
        }
        (SemanticClass::Timestamp, Some(FieldRule::Timestamp(rule))) => Some(format!("timestamp, {:?}", rule.format)),
        (SemanticClass::Timestamp, _) => Some("timestamp".to_owned()),
        (SemanticClass::Volatile, _) => Some("volatile, changes per session".to_owned()),
        (SemanticClass::SessionId, Some(FieldRule::SessionId(rule))) => {
            Some(format!("session id, assigned by the {:?}", rule.origin).to_lowercase())
        }
        (SemanticClass::SessionId, _) => Some("session id".to_owned()),
        (SemanticClass::Checksum, Some(FieldRule::Checksum(rule))) => {
            let position = match rule.position {
                ChecksumPosition::End => "at the end of the message".to_owned(),
                ChecksumPosition::Fixed => format!("at offset {}", field.offset),
            };
            Some(format!(
                "checksum {}, over bytes from {} up to this field, {position}",
                algorithm_name(&rule.algorithm),
                rule.start
            ))
        }
        (SemanticClass::Checksum, _) => Some("checksum".to_owned()),
        (SemanticClass::Size, Some(FieldRule::Size(rule))) => Some(format!(
            "size: value * {} + {} is the length of the {}",
            rule.scale,
            rule.delta,
            match rule.span {
                SizeSpan::WholeMessage => "whole message",
                SizeSpan::AfterField => "bytes after this field",
                SizeSpan::NextField => "next field",
            }
        )),
        (SemanticClass::Size, _) => Some("size".to_owned()),
        (SemanticClass::Variants { values }, _) => Some(format!(
            "one of {}",
            values
                .iter()
                .map(|value| hex_literal(value))
                .collect::<Vec<_>>()
                .join(", ")
        )),
        _ => None,
    }
}

fn request_field_name<'a>(spec: &'a Spec, response: &MessageType, index: usize) -> Option<&'a str> {
    let request = spec
        .messages
        .iter()
        .find(|m| Some(&m.id) == response.responds_to.as_ref())?;
    request.fields.get(index).map(|field| field.name.as_str())
}

/// Nome legível do algoritmo de checksum.
pub(crate) fn algorithm_name(algorithm: &camazotz_spec::ChecksumAlgorithm) -> String {
    use camazotz_spec::ChecksumAlgorithm as A;
    match algorithm {
        A::Sum { bits } => format!("sum{bits}"),
        A::TwosComplementSum { bits } => format!("twos-complement sum{bits}"),
        A::Xor => "xor8".to_owned(),
        A::Crc(params) => format!(
            "crc{} (poly 0x{:x}, init 0x{:x}, refin {}, refout {}, xorout 0x{:x})",
            params.width, params.poly, params.init, params.reflect_in, params.reflect_out, params.xor_out
        ),
    }
}

/// `0x` mais os bytes em hexadecimal minúsculo.
pub(crate) fn hex_literal(bytes: &[u8]) -> String {
    let mut out = String::from("0x");
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_are_snake_case_and_never_reserved() {
        assert_eq!(snake("to_device.op_0x01"), "to_device_op_0x01");
        assert_eq!(snake("Get Item"), "get_item");
        assert_eq!(snake("0x01"), "f_0x01");
        assert_eq!(snake("type"), "f_type");
        assert_eq!(snake("???"), "f");
    }

    #[test]
    fn repeated_names_get_a_numeric_suffix() {
        let mut used = HashSet::new();
        assert_eq!(unique("a".to_owned(), &mut used), "a");
        assert_eq!(unique("a".to_owned(), &mut used), "a_2");
        assert_eq!(unique("a".to_owned(), &mut used), "a_3");
    }
}
