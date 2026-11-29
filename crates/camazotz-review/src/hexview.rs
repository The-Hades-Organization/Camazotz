//! Vista hexadecimal de uma mensagem: linhas de 16 bytes, cor ANSI por classe (ou uma linha com a letra do campo sob
//! cada byte), legenda e a tabela de campos.

use std::fmt::Write as _;

use camazotz_infer::class_name;
use camazotz_spec::{MessageType, NodeClass, Spec, Structure, StructureShape, normalized_path, walk_blocks};

use crate::decode::decode_field;
use crate::matching::Captured;

const ROW: usize = 16;

/// Um campo como a vista o mostra: faixa de bytes `start..end`, classe, valor.
#[derive(Debug, Clone, PartialEq)]
pub struct FieldView {
    pub index: usize,
    pub name: String,
    pub start: usize,
    pub end: usize,
    pub class: &'static str,
    pub value: String,
    pub confidence: f64,
}

/// Letra que marca a classe na vista sem cor.
pub fn class_letter(class: &str) -> char {
    match class {
        "constant" => 'C',
        "variants" => 'V',
        "size" => 'S',
        "counter" => 'N',
        "enumeration" => 'E',
        "string" => 'T',
        "echo" => 'O',
        "timestamp" => 'D',
        "volatile" => 'L',
        "checksum" => 'K',
        "session_id" => 'I',
        _ => '?',
    }
}

/// Código de cor ANSI (31 a 36) da classe; `unknown` fica sem cor.
pub(crate) fn class_color(class: &str) -> Option<u8> {
    match class {
        "constant" | "variants" => Some(32),
        "size" | "checksum" => Some(33),
        "counter" | "session_id" => Some(34),
        "enumeration" | "echo" => Some(35),
        "string" | "timestamp" | "volatile" => Some(36),
        _ => None,
    }
}

/// Os campos do tipo refeitos para esta mensagem (largura variável) e cortados ao que a mensagem tem.
pub fn field_views(ty: &MessageType, bytes: &[u8]) -> Vec<FieldView> {
    let layout = ty.resolved(bytes).unwrap_or_else(|| ty.clone());
    layout
        .fields
        .iter()
        .enumerate()
        .map(|(index, field)| FieldView {
            index,
            name: field.name.clone(),
            start: field.offset,
            end: (field.offset + field.width).min(bytes.len().max(field.offset)),
            class: class_name(&field.semantics),
            value: decode_field(field, bytes),
            confidence: field.confidence.get(),
        })
        .collect()
}

/// Classe de vista de uma folha da estrutura.
fn node_class_name(class: Option<&NodeClass>) -> &'static str {
    match class {
        Some(NodeClass::Constant { .. }) => "constant",
        Some(NodeClass::Enumeration { .. }) => "enumeration",
        Some(NodeClass::Counter) => "counter",
        Some(NodeClass::Echo { .. }) => "echo",
        Some(NodeClass::Identifier { .. }) => "session_id",
        Some(NodeClass::String { .. }) => "string",
        Some(NodeClass::Volatile) => "volatile",
        Some(NodeClass::Unknown) | None => "unknown",
    }
}

/// Classe por byte dentro das estruturas TLV do tipo: tag e comprimento de cada bloco são `size`, o valor de uma
/// folha tem a classe do nó. Bytes fora de bloco, ou de blocos sem nó, ficam `None` (vale a classe do campo).
pub fn node_classes(structures: &[Structure], ty: &MessageType, bytes: &[u8]) -> Vec<Option<&'static str>> {
    let mut overlay = vec![None; bytes.len()];
    for structure in structures.iter().filter(|structure| structure.message == ty.id) {
        let StructureShape::Tlv { tag, length, nodes, .. } = &structure.shape else {
            continue;
        };
        let Some(span) = ty.field_span(bytes, structure.field) else {
            continue;
        };
        let start = span.start.min(bytes.len());
        let end = bytes.len();
        let find = |path: &str| nodes.iter().find(|node| normalized_path(&node.path) == path);
        let descend = |path: &str| find(path).is_some_and(|node| node.constructed);
        for block in walk_blocks(*tag, *length, &bytes[start..end], &descend) {
            for index in block.header {
                overlay[start + index] = Some("size");
            }
            if let Some(node) = find(&block.path)
                && !node.constructed
            {
                for index in block.value {
                    overlay[start + index] = Some(node_class_name(node.class.as_ref()));
                }
            }
        }
    }
    overlay
}

/// Índice do campo que cobre cada byte.
fn owners(views: &[FieldView], len: usize) -> Vec<Option<usize>> {
    let mut owner = vec![None; len];
    for view in views {
        for slot in owner.iter_mut().take(view.end.min(len)).skip(view.start) {
            *slot = Some(view.index);
        }
    }
    owner
}

/// Hexadecimal da mensagem; `selected` destaca um campo. Com `color`, a cor marca a classe; sem, uma linha com a
/// letra do campo fica sob cada linha de bytes.
pub fn render_message(ty: Option<&MessageType>, bytes: &[u8], color: bool, selected: Option<usize>) -> String {
    render_message_in(ty, &[], bytes, color, selected)
}

/// Como [`render_message`], com as estruturas da spec: os bytes dentro de um bloco TLV levam a classe do nó.
pub fn render_message_in(
    ty: Option<&MessageType>,
    structures: &[Structure],
    bytes: &[u8],
    color: bool,
    selected: Option<usize>,
) -> String {
    let overlay = ty.map(|ty| node_classes(structures, ty, bytes)).unwrap_or_default();
    let views = ty.map(|ty| field_views(ty, bytes)).unwrap_or_default();
    let owner = owners(&views, bytes.len());
    let mut out = String::new();
    for (row, chunk) in bytes.chunks(ROW).enumerate() {
        let base = row * ROW;
        let _ = write!(out, "{base:04x}  ");
        let mut letters = String::new();
        for (column, byte) in chunk.iter().enumerate() {
            let field = owner[base + column];
            let view = field.map(|index| &views[index]);
            let class = overlay
                .get(base + column)
                .copied()
                .flatten()
                .or(view.map(|view| view.class));
            let cell = format!("{byte:02x}");
            if color {
                let mut codes = Vec::new();
                if field.is_some() && field == selected {
                    codes.push("7".to_owned());
                }
                if let Some(code) = class.and_then(class_color) {
                    codes.push(code.to_string());
                }
                if codes.is_empty() {
                    out.push_str(&cell);
                } else {
                    let _ = write!(out, "\x1b[{}m{cell}\x1b[0m", codes.join(";"));
                }
            } else {
                out.push_str(&cell);
                letters.push(class.map_or('.', class_letter));
                letters.push(if field.is_some() && field == selected { '*' } else { ' ' });
                letters.push(' ');
            }
            out.push(' ');
        }
        out.push_str(&" ".repeat((ROW - chunk.len()) * 3));
        out.push(' ');
        out.extend(chunk.iter().map(|byte| {
            if byte.is_ascii_graphic() || *byte == b' ' {
                *byte as char
            } else {
                '.'
            }
        }));
        out.push('\n');
        if !color {
            let _ = writeln!(out, "      {}", letters.trim_end());
        }
    }
    out
}

/// Legenda das letras de classe.
pub fn legend() -> &'static str {
    "Legend: C constant, V variants, S size, N counter, E enumeration, T string, O echo, D timestamp, L volatile, \
     K checksum, I session id, ? unknown, . outside any field"
}

/// Tabela nome, faixa, classe, valor e confiança de cada campo.
pub fn field_table(views: &[FieldView], selected: Option<usize>) -> String {
    let mut out = String::new();
    for view in views {
        let mark = if Some(view.index) == selected { '>' } else { ' ' };
        let _ = writeln!(
            out,
            "{mark} {:>2} {:<20} {:>4}..{:<4} {:<12} {:<22} {:.2}",
            view.index, view.name, view.start, view.end, view.class, view.value, view.confidence
        );
    }
    out
}

/// A vista em texto de um conjunto de mensagens: o tipo casado, o hexadecimal e a tabela de campos de cada uma.
pub fn render_plain(spec: &Spec, messages: &[(usize, &Captured, Option<usize>)], color: bool) -> String {
    let mut out = String::new();
    for (number, message, matched) in messages {
        let ty = matched.and_then(|index| spec.messages.get(index));
        let label = ty.map_or("(no type matched)", |ty| ty.id.as_str());
        let _ = writeln!(
            out,
            "Message {number}: {label} ({:?}, {} bytes)",
            message.direction,
            message.bytes.len()
        );
        out.push_str(&render_message_in(ty, &spec.structures, &message.bytes, color, None));
        if let Some(ty) = ty {
            out.push_str(&field_table(&field_views(ty, &message.bytes), None));
        }
        out.push('\n');
    }
    out.push_str(legend());
    out.push('\n');
    out
}

#[cfg(test)]
mod tests {
    use camazotz_spec::{Confidence, Direction, Endianness, Field, MessageRole, SemanticClass};

    use super::*;

    fn field(name: &str, offset: usize, width: usize, semantics: SemanticClass) -> Field {
        Field {
            name: name.to_owned(),
            offset,
            width,
            endianness: Endianness::Big,
            semantics,
            confidence: Confidence::new(0.9).expect("valid"),
            evidence: Vec::new(),
            rule: None,
            delimiter: None,
        }
    }

    fn ty() -> MessageType {
        MessageType {
            id: "t".to_owned(),
            opcode: None,
            type_key: None,
            direction: Direction::ClientToDevice,
            role: MessageRole::Request,
            responds_to: None,
            responds_to_also: Vec::new(),
            answered_opcodes: Vec::new(),
            fidelity: None,
            initiative: None,
            fields: vec![
                field("head", 0, 1, SemanticClass::Constant { value: vec![0x10] }),
                field("seq", 1, 2, SemanticClass::Counter),
            ],
        }
    }

    #[test]
    fn without_color_a_letter_line_sits_under_the_bytes() {
        let out = render_message(Some(&ty()), &[0x10, 0, 7, 0xff], false, Some(1));
        let lines: Vec<&str> = out.lines().collect();
        assert!(lines[0].starts_with("0000  10 00 07 ff "), "{out}");
        assert_eq!(lines[1].trim(), "C  N* N* .");
    }

    #[test]
    fn with_color_the_bytes_carry_ansi_codes_and_there_is_no_letter_line() {
        let out = render_message(Some(&ty()), &[0x10, 0, 7], true, None);
        assert!(out.contains("\x1b[32m10\x1b[0m"), "{out:?}");
        assert!(out.contains("\x1b[34m00\x1b[0m"), "{out:?}");
        assert_eq!(out.lines().count(), 1);
    }

    #[test]
    fn the_table_lists_name_range_class_and_value() {
        let table = field_table(&field_views(&ty(), &[0x10, 0, 7]), Some(0));
        assert!(table.contains("> "), "{table}");
        assert!(
            table.contains("seq")
                && table.contains("1..3")
                && table.contains("counter")
                && table.contains("7 (0x0007)")
        );
    }

    #[test]
    fn given_a_tlv_structure_when_rendering_then_tags_are_size_and_leaves_take_the_node_class() {
        use camazotz_spec::{LengthForm, Structure, StructureNode, StructureShape, TagForm};

        let mut ty = ty();
        ty.fields = vec![field("body", 0, 9, SemanticClass::Unknown)];
        let node = |path: &str, constructed: bool, class: Option<NodeClass>| StructureNode {
            path: path.to_owned(),
            constructed,
            occurs: None,
            class,
            length_range: None,
            confidence: None,
            evidence: Vec::new(),
        };
        let structure = Structure {
            message: "t".to_owned(),
            field: 0,
            shape: StructureShape::Tlv {
                tag: TagForm::Fixed {
                    width: 1,
                    endianness: None,
                },
                length: LengthForm::ShortLong,
                max_depth: 2,
                nodes: vec![node("/30", true, None), node("/30/02", false, Some(NodeClass::Counter))],
            },
        };
        let bytes = [0x30, 0x03, 0x02, 0x01, 0x07, 0xaa, 0xbb, 0xcc, 0xdd];
        let overlay = node_classes(&[structure], &ty, &bytes);
        assert_eq!(
            overlay[..6],
            [
                Some("size"),
                Some("size"),
                Some("size"),
                Some("size"),
                Some("counter"),
                None
            ]
        );
    }
}
