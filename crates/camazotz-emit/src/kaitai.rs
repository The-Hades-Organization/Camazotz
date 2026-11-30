//! Saída Kaitai (`emit kaitai`): o `.ksy` nasce de um modelo tipado (`KsyFile`, `KsyType`, `KsySeq`), que também tem um
//! interpretador. O interpretador lê os bytes de uma mensagem com o mesmo modelo que o YAML descreve, e é com ele que
//! os testes provam que o arquivo chega ao fim de cada mensagem do corpus com o tipo que a especificação atribui.

use std::cell::Cell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;

use camazotz_spec::{
    Direction, Endianness, Field, FieldRule, LengthForm, MessageBody, SemanticClass, SizeRule, SizeSpan, Spec,
    StringEncoding, Structure, StructureShape, TagForm, path_steps,
};

use crate::layout::{
    Emitted, FieldStep, Kind, Layout, Step, classify, describe, hex_literal, is_number_width, layouts, snake, unique,
};
use crate::simulator::GeneratedFile;

/// Opções de `emit kaitai`.
#[derive(Debug, Clone, Default)]
pub struct KaitaiOptions {
    /// Identificador do tipo raiz; sem ele vem de `protocol.name`.
    pub name: Option<String>,
}

/// Erros de `emit kaitai`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KaitaiError {
    /// A especificação não tem tipo de mensagem.
    NoMessage,
    /// `--name` não vira um identificador Kaitai (`[a-z][a-z0-9_]*`).
    InvalidName(String),
}

impl std::fmt::Display for KaitaiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoMessage => f.write_str("specification has no message type"),
            Self::InvalidName(name) => {
                write!(
                    f,
                    "`{name}` is not a valid Kaitai id: use letters, digits and `_`, starting with a letter"
                )
            }
        }
    }
}

impl std::error::Error for KaitaiError {}

/// Identificador de um tipo ou de um campo no `.ksy`.
const TLV_ITEMS: &str = "tlv_items";
const TLV_ITEM: &str = "tlv_item";
/// Maior largura de comprimento estendido da forma curta/longa (`0x80 + n`, n de 1 a 4).
const SHORT_LONG_MAX_EXTENSION: usize = 4;
/// Primeiro valor de comprimento que usa a forma longa.
const SHORT_LONG_THRESHOLD: usize = 0x80;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KsyEndian {
    Big,
    Little,
}

impl KsyEndian {
    fn suffix(self) -> &'static str {
        match self {
            Self::Big => "be",
            Self::Little => "le",
        }
    }
}

/// Expressão de tamanho: `campo * escala + delta - descontado`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KsySizeExpr {
    pub field: String,
    pub scale: u64,
    pub delta: i64,
    /// Bytes que o campo de tamanho conta e que ficam antes do trecho (`whole_message`).
    pub minus: usize,
}

impl KsySizeExpr {
    fn render(&self) -> String {
        let mut text = if self.scale == 1 {
            self.field.clone()
        } else {
            format!("{} * {}", self.field, self.scale)
        };
        let delta = self.delta - i64::try_from(self.minus).unwrap_or(i64::MAX);
        match delta {
            0 => {}
            1.. => {
                let _ = write!(text, " + {delta}");
            }
            _ => {
                let _ = write!(text, " - {}", delta.unsigned_abs());
            }
        }
        text
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KsySize {
    Fixed(usize),
    Expr(KsySizeExpr),
    /// Até o fim do fluxo (`size-eos`).
    Eos,
    /// Até o byte (não incluído nem consumido).
    Terminator(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KsyEncoding {
    Ascii,
    Utf8,
}

impl KsyEncoding {
    fn name(self) -> &'static str {
        match self {
            Self::Ascii => "ASCII",
            Self::Utf8 => "UTF-8",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KsyKind {
    Contents(Vec<u8>),
    /// Inteiro sem sinal; sem ordem, vale a de `meta.endian`.
    Uint {
        width: usize,
        endian: Option<KsyEndian>,
    },
    Str {
        encoding: KsyEncoding,
        size: KsySize,
    },
    Bytes(KsySize),
    /// Outro tipo do arquivo, opcionalmente dentro de um trecho de tamanho dado.
    Sub {
        type_id: String,
        size: Option<KsySize>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KsyRepeat {
    Eos,
    /// Tantas vezes quanto o valor do campo.
    Count(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KsySeq {
    pub id: String,
    pub kind: KsyKind,
    /// Enumeração que dá nome aos valores do inteiro.
    pub enum_id: Option<String>,
    pub repeat: Option<KsyRepeat>,
    pub doc: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KsyType {
    pub id: String,
    pub doc: Option<String>,
    pub seq: Vec<KsySeq>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KsyEnum {
    pub id: String,
    pub values: Vec<(u64, String)>,
}

/// Como o tipo raiz escolhe o tipo da mensagem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KsyDispatch {
    Opcode {
        offset: usize,
        width: usize,
        endian: Option<KsyEndian>,
        mask: Option<u64>,
        cases: Vec<(u64, String)>,
    },
    /// Token de texto do cabeçalho: o de posição `index` ao dividir a mensagem pelo byte `terminator`.
    Key {
        index: usize,
        terminator: u8,
        cases: Vec<(String, String)>,
    },
}

/// Blocos tag-comprimento-valor: tipos `tlv_items` e `tlv_item`, recursivos.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KsyTlv {
    pub tag: TagForm,
    pub length: LengthForm,
    /// Tags (bytes do fio) cujo valor traz outros blocos.
    pub constructed: Vec<Vec<u8>>,
    pub max_depth: usize,
}

/// O arquivo `.ksy` inteiro.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KsyFile {
    pub id: String,
    pub endian: Option<KsyEndian>,
    pub doc: String,
    /// Campo `message` do tipo raiz.
    pub dispatch: Option<KsyDispatch>,
    /// Tipo que a raiz lê quando não há despacho.
    pub fallback: Option<String>,
    pub types: Vec<KsyType>,
    pub enums: Vec<KsyEnum>,
    pub tlv: Option<KsyTlv>,
    /// Tipos de mensagem de cada sentido, para o teste achar o tipo certo.
    pub directions: BTreeMap<String, Direction>,
    /// Identificador do tipo no `.ksy` de cada tipo de mensagem, pelo id da especificação.
    pub idents: BTreeMap<String, String>,
}

/// Gera o `.ksy` da especificação.
pub fn generate_kaitai(spec: &Spec, options: &KaitaiOptions) -> Result<Emitted, KaitaiError> {
    let (file, rules_kept) = build_kaitai(spec, options)?;
    Ok(Emitted {
        files: vec![GeneratedFile {
            path: format!("{}.ksy", file.id),
            contents: file.render(),
            write_once: false,
        }],
        rules_kept,
        machines_kept: usize::from(spec.states.is_some()),
    })
}

/// O modelo tipado do `.ksy` (e quantas regras ficaram só em `doc`).
pub fn build_kaitai(spec: &Spec, options: &KaitaiOptions) -> Result<(KsyFile, usize), KaitaiError> {
    let id = match &options.name {
        Some(name) => valid_id(name)?,
        None => snake(&spec.protocol.name),
    };
    let all = layouts(spec);
    if all.is_empty() {
        return Err(KaitaiError::NoMessage);
    }
    let mut builder = Builder {
        spec,
        endian: common_endianness(spec, &all),
        types: Vec::new(),
        enums: Vec::new(),
        tlv: None,
        rules_kept: 0,
    };
    let mut directions = BTreeMap::new();
    let mut idents = BTreeMap::new();
    for layout in &all {
        directions.insert(layout.ident.clone(), layout.message.direction);
        idents.insert(layout.message.id.clone(), layout.ident.clone());
        builder.message(layout);
    }
    let top = if all
        .iter()
        .any(|layout| layout.message.direction == Direction::ClientToDevice)
    {
        Direction::ClientToDevice
    } else {
        Direction::DeviceToClient
    };
    let selected: Vec<&Layout<'_>> = all.iter().filter(|layout| layout.message.direction == top).collect();
    let dispatch = dispatch(&selected, builder.endian);
    let in_switch: HashSet<&str> = match &dispatch {
        Some(KsyDispatch::Opcode { cases, .. }) => cases.iter().map(|(_, name)| name.as_str()).collect(),
        Some(KsyDispatch::Key { cases, .. }) => cases.iter().map(|(_, name)| name.as_str()).collect(),
        None => HashSet::new(),
    };
    for layout in &all {
        if layout.message.direction == top
            && !in_switch.contains(layout.ident.as_str())
            && dispatch.is_some()
            && let Some(ksy) = builder.types.iter_mut().find(|ksy| ksy.id == layout.ident)
        {
            let note = "Not in the switch of the top-level type: its type field is not the one the switch reads.";
            ksy.doc = Some(match ksy.doc.take() {
                Some(doc) => format!("{doc} {note}"),
                None => note.to_owned(),
            });
        }
    }
    let other: Vec<&str> = all
        .iter()
        .filter(|layout| layout.message.direction != top)
        .map(|layout| layout.ident.as_str())
        .collect();
    let mut doc = format!("The top-level type parses {} messages.", direction_name(top));
    if !other.is_empty() {
        let _ = write!(
            doc,
            " Types of the other direction ({}) are types of this file; parse them by name.",
            other.join(", ")
        );
    }
    if let Some(machine) = &spec.states {
        let _ = write!(
            doc,
            " Conversation state machine (documentation only): {} states, {} transitions, initial state `{}`.",
            machine.states.len(),
            machine.transitions.len(),
            machine.initial
        );
    }
    let fallback = if dispatch.is_none() {
        selected.first().map(|layout| layout.ident.clone())
    } else {
        None
    };
    Ok((
        KsyFile {
            id,
            endian: builder.endian,
            doc,
            dispatch,
            fallback,
            types: builder.types,
            enums: builder.enums,
            tlv: builder.tlv,
            directions,
            idents,
        },
        builder.rules_kept,
    ))
}

fn direction_name(direction: Direction) -> &'static str {
    match direction {
        Direction::ClientToDevice => "client_to_device",
        Direction::DeviceToClient => "device_to_client",
    }
}

/// `--name` já normalizado; recusa o que não sobra como identificador.
fn valid_id(name: &str) -> Result<String, KaitaiError> {
    let id = snake(name);
    let letters = name.chars().any(|c| c.is_ascii_alphabetic());
    if !letters
        || name
            .chars()
            .any(|c| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | ' ' | '.')))
    {
        return Err(KaitaiError::InvalidName(name.to_owned()));
    }
    Ok(id)
}

fn endian_of(endianness: Endianness) -> KsyEndian {
    if endianness == Endianness::Big {
        KsyEndian::Big
    } else {
        KsyEndian::Little
    }
}

/// A ordem comum a todos os números de mais de um byte, quando há uma só (`meta.endian`).
fn common_endianness(spec: &Spec, all: &[Layout<'_>]) -> Option<KsyEndian> {
    let mut found: Option<KsyEndian> = None;
    let mut mixed = false;
    let mut note = |width: usize, endianness: Endianness| {
        if width > 1 && is_number_width(width) {
            let endian = endian_of(endianness);
            match found {
                Some(previous) if previous != endian => mixed = true,
                _ => found = Some(endian),
            }
        }
    };
    for layout in all {
        for step in layout.fields() {
            if step.kind == Kind::Number {
                note(step.width(), step.endianness());
            }
        }
        if let Some(opcode) = layout.message.opcode {
            note(opcode.width, opcode.endianness);
        }
    }
    for structure in &spec.structures {
        if let StructureShape::Records { record, .. } = &structure.shape {
            for field in record {
                if classify(field, false, None) == Kind::Number {
                    note(field.width, field.endianness);
                }
            }
        }
        if let StructureShape::Tlv { tag, length, .. } = &structure.shape {
            if let TagForm::Fixed { width, endianness } = tag {
                note(*width, endianness.unwrap_or(Endianness::Big));
            }
            if let LengthForm::Fixed { width, endianness } = length {
                note(*width, endianness.unwrap_or(Endianness::Big));
            }
        }
    }
    if mixed { None } else { found }
}

/// O despacho do tipo raiz: pelo opcode (a primeira forma de opcode dos tipos do sentido) ou pelo token de texto.
fn dispatch(selected: &[&Layout<'_>], file_endian: Option<KsyEndian>) -> Option<KsyDispatch> {
    let first = selected.iter().find_map(|layout| layout.message.opcode);
    if let Some(first) = first {
        let mut cases: Vec<(u64, String)> = Vec::new();
        for layout in selected {
            let Some(opcode) = layout.message.opcode else { continue };
            let same = (opcode.offset, opcode.width, opcode.endianness, opcode.mask)
                == (first.offset, first.width, first.endianness, first.mask);
            if same && !cases.iter().any(|(value, _)| *value == opcode.value) {
                cases.push((opcode.value, layout.ident.clone()));
            }
        }
        let endian = (first.width > 1)
            .then(|| endian_of(first.endianness))
            .filter(|e| Some(*e) != file_endian);
        let explicit = if first.width > 1 && file_endian.is_none() {
            Some(endian_of(first.endianness))
        } else {
            endian
        };
        return Some(KsyDispatch::Opcode {
            offset: first.offset,
            width: first.width,
            endian: explicit,
            mask: first.mask,
            cases,
        });
    }
    let mut reference = None;
    let mut cases: Vec<(String, String)> = Vec::new();
    for layout in selected {
        let Some(key) = layout.message.type_key.as_ref() else {
            continue;
        };
        if *reference.get_or_insert((key.index, key.separator)) == (key.index, key.separator)
            && !cases.iter().any(|(value, _)| *value == key.value)
        {
            cases.push((key.value.clone(), layout.ident.clone()));
        }
    }
    reference.map(|(index, terminator)| KsyDispatch::Key {
        index,
        terminator,
        cases,
    })
}

struct Builder<'a> {
    spec: &'a Spec,
    endian: Option<KsyEndian>,
    types: Vec<KsyType>,
    enums: Vec<KsyEnum>,
    tlv: Option<KsyTlv>,
    rules_kept: usize,
}

impl Builder<'_> {
    fn uint(&self, width: usize, endianness: Endianness) -> KsyKind {
        let endian = (width > 1 && self.endian.is_none()).then(|| endian_of(endianness));
        KsyKind::Uint { width, endian }
    }

    fn message(&mut self, layout: &Layout<'_>) {
        let seq = self.steps(layout, &layout.steps, &layout.ident);
        let mut notes = Vec::new();
        if layout.message.opcode.is_none() && layout.message.type_key.is_none() {
            notes.push(
                "Has neither an opcode nor a type key: it is not in the switch of the top-level type.".to_owned(),
            );
        }
        if !layout.omitted.is_empty() {
            let names: Vec<String> = layout
                .omitted
                .iter()
                .map(|field| format!("{} (offset {}, width {})", field.name, field.offset, field.width))
                .collect();
            notes.push(format!("Fields kept as documentation only: {}.", names.join(", ")));
        }
        self.types.push(KsyType {
            id: layout.ident.clone(),
            doc: (!notes.is_empty()).then(|| notes.join(" ")),
            seq,
        });
    }

    fn steps(&mut self, layout: &Layout<'_>, steps: &[Step<'_>], owner: &str) -> Vec<KsySeq> {
        let mut seq = Vec::new();
        for step in steps {
            match step {
                Step::Lead(width) => seq.push(plain(
                    "lead",
                    KsyKind::Bytes(KsySize::Fixed(*width)),
                    Some("Bytes the specification does not describe."),
                )),
                Step::Field(field) => seq.push(self.field(layout, field)),
                Step::Window(window) => {
                    let type_id = format!("{owner}_body");
                    let inner = self.steps(layout, &window.steps, &type_id);
                    self.types.push(KsyType {
                        id: type_id.clone(),
                        doc: Some(format!("The bytes measured by `{}`.", window.size_name)),
                        seq: inner,
                    });
                    seq.push(plain(
                        "body",
                        KsyKind::Sub {
                            type_id,
                            size: Some(KsySize::Expr(size_expr(
                                &window.size_name,
                                window.rule,
                                window.consumed,
                            ))),
                        },
                        None,
                    ));
                }
                Step::Structure(field, structure) => seq.push(self.structure(layout, field, structure)),
                Step::Body(field, body) => seq.push(plain(
                    &field.name,
                    KsyKind::Str {
                        encoding: KsyEncoding::Utf8,
                        size: KsySize::Eos,
                    },
                    Some(&body_doc(body)),
                )),
                Step::Rest => seq.push(plain(
                    "rest",
                    KsyKind::Bytes(KsySize::Eos),
                    Some("The rest of the message."),
                )),
            }
        }
        seq
    }

    fn field(&mut self, layout: &Layout<'_>, step: &FieldStep<'_>) -> KsySeq {
        let field = step.field;
        let mut doc = describe(self.spec, layout, step);
        let expressed_size = matches!(field.rule, Some(FieldRule::Size(rule))
            if rule.span != SizeSpan::NextField && layout_has_window(layout, step.index))
            || layout
                .fields()
                .iter()
                .any(|other| other.measured_by.is_some_and(|(index, _)| index == step.index));
        if field.rule.is_some() && !expressed_size {
            self.rules_kept += 1;
        }
        let mut enum_id = None;
        let kind = match &step.kind {
            Kind::Constant(bytes) => KsyKind::Contents(bytes.clone()),
            Kind::Number => {
                if let (SemanticClass::Enumeration { values }, None) = (&field.semantics, step.sensitive) {
                    let id = format!("{}_{}", layout.ident, step.name);
                    self.enums.push(KsyEnum {
                        id: id.clone(),
                        values: enum_values(values),
                    });
                    enum_id = Some(id);
                }
                self.uint(step.width(), step.endianness())
            }
            Kind::DecimalText => {
                doc = Some(join_doc(doc, "decimal digits in ASCII"));
                KsyKind::Str {
                    encoding: KsyEncoding::Ascii,
                    size: KsySize::Fixed(step.width()),
                }
            }
            Kind::Text(encoding) => KsyKind::Str {
                encoding: encoding_of(*encoding),
                size: self.sized(layout, step),
            },
            Kind::Delimited(byte) => KsyKind::Str {
                encoding: KsyEncoding::Ascii,
                size: KsySize::Terminator(*byte),
            },
            Kind::Bytes => KsyKind::Bytes(self.sized(layout, step)),
        };
        if let SemanticClass::Variants { values } = &field.semantics {
            doc = Some(join_doc(
                doc,
                &format!(
                    "variants: {}",
                    values.iter().map(|v| hex_literal(v)).collect::<Vec<_>>().join(", ")
                ),
            ));
        }
        KsySeq {
            id: step.name.clone(),
            kind,
            enum_id,
            repeat: None,
            doc,
        }
    }

    /// Tamanho de um campo de largura fixa, ou o medido por um campo de tamanho anterior (`next_field`).
    fn sized(&self, layout: &Layout<'_>, step: &FieldStep<'_>) -> KsySize {
        if let Some((index, rule)) = step.measured_by
            && let Some(size) = layout.fields().into_iter().find(|candidate| candidate.index == index)
        {
            return KsySize::Expr(size_expr(&size.name, rule, 0));
        }
        KsySize::Fixed(step.width())
    }

    fn structure(&mut self, layout: &Layout<'_>, field: &FieldStep<'_>, structure: &Structure) -> KsySeq {
        match &structure.shape {
            StructureShape::Tlv {
                tag,
                length,
                max_depth,
                nodes,
            } => {
                let mut constructed: Vec<Vec<u8>> = Vec::new();
                let mut kept = false;
                for node in nodes.iter().filter(|node| node.constructed) {
                    let last = path_steps(&node.path).and_then(|steps| steps.last().copied());
                    let raw = last.and_then(|step| decode_hex(step.strip_suffix("[]").unwrap_or(step)));
                    match (raw, tag) {
                        (Some(raw), TagForm::Fixed { .. }) if !constructed.contains(&raw) => constructed.push(raw),
                        (Some(_), TagForm::Fixed { .. }) => {}
                        _ => kept = true,
                    }
                }
                if kept {
                    self.rules_kept += 1;
                }
                self.tlv = Some(KsyTlv {
                    tag: *tag,
                    length: *length,
                    constructed,
                    max_depth: *max_depth,
                });
                plain(
                    &field.name,
                    KsyKind::Sub {
                        type_id: TLV_ITEMS.to_owned(),
                        size: Some(KsySize::Eos),
                    },
                    Some(&format!(
                        "Nested blocks, up to {max_depth} levels deep (Kaitai has no depth limit; a reader should enforce it)."
                    )),
                )
            }
            StructureShape::Records { count_field, record } => {
                let type_id = format!("{}_record", layout.ident);
                let mut used = HashSet::new();
                let mut sorted: Vec<&Field> = record.iter().collect();
                sorted.sort_by_key(|field| field.offset);
                let mut seq = Vec::new();
                let mut end = 0;
                for item in sorted {
                    if item.offset != end {
                        break;
                    }
                    end = item.offset + item.width;
                    let name = unique(snake(&item.name), &mut used);
                    let kind = match classify(item, false, None) {
                        Kind::Constant(bytes) => KsyKind::Contents(bytes),
                        Kind::Number => self.uint(item.width, item.endianness),
                        Kind::Text(encoding) => KsyKind::Str {
                            encoding: encoding_of(encoding),
                            size: KsySize::Fixed(item.width),
                        },
                        Kind::DecimalText | Kind::Delimited(_) | Kind::Bytes => {
                            KsyKind::Bytes(KsySize::Fixed(item.width))
                        }
                    };
                    seq.push(plain(&name, kind, None));
                }
                self.types.push(KsyType {
                    id: type_id.clone(),
                    doc: Some("One record of the list.".to_owned()),
                    seq,
                });
                let count = count_field.and_then(|index| {
                    layout
                        .fields()
                        .into_iter()
                        .find(|candidate| candidate.index == index)
                        .map(|f| f.name.clone())
                });
                KsySeq {
                    id: "records".to_owned(),
                    kind: KsyKind::Sub { type_id, size: None },
                    enum_id: None,
                    repeat: Some(count.map_or(KsyRepeat::Eos, KsyRepeat::Count)),
                    doc: None,
                }
            }
        }
    }
}

fn layout_has_window(layout: &Layout<'_>, index: usize) -> bool {
    layout
        .steps
        .iter()
        .any(|step| matches!(step, Step::Window(window) if window.size_field == index))
}

fn plain(id: &str, kind: KsyKind, doc: Option<&str>) -> KsySeq {
    KsySeq {
        id: id.to_owned(),
        kind,
        enum_id: None,
        repeat: None,
        doc: doc.map(str::to_owned),
    }
}

fn join_doc(doc: Option<String>, extra: &str) -> String {
    match doc {
        Some(doc) => format!("{doc}; {extra}"),
        None => extra.to_owned(),
    }
}

fn encoding_of(encoding: StringEncoding) -> KsyEncoding {
    match encoding {
        StringEncoding::Ascii => KsyEncoding::Ascii,
        StringEncoding::Utf8 => KsyEncoding::Utf8,
    }
}

fn size_expr(field: &str, rule: SizeRule, consumed: usize) -> KsySizeExpr {
    KsySizeExpr {
        field: field.to_owned(),
        scale: rule.scale,
        delta: rule.delta,
        minus: if rule.span == SizeSpan::WholeMessage {
            consumed
        } else {
            0
        },
    }
}

fn enum_values(values: &[u64]) -> Vec<(u64, String)> {
    values.iter().map(|value| (*value, format!("v_{value}"))).collect()
}

pub(crate) fn body_doc(body: &MessageBody) -> String {
    let fields = body.schema.json_fields();
    let listed: Vec<String> = fields
        .iter()
        .map(|field| {
            format!(
                "{}: {}{}",
                field.path,
                field.json_type.as_str(),
                if field.optional { "?" } else { "" }
            )
        })
        .collect();
    format!("JSON document. Schema: {}.", listed.join(", "))
}

// `is_multiple_of` exige Rust 1.90 e o MSRV do workspace é 1.88.
#[allow(clippy::manual_is_multiple_of)]
fn decode_hex(text: &str) -> Option<Vec<u8>> {
    if text.is_empty() || text.len() % 2 != 0 {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(text.get(at..at + 2)?, 16).ok())
        .collect()
}

// --- Renderização do YAML ---

fn quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', "''"))
}

impl KsyKind {
    /// `type`, `size` e afins de um campo, já recuados em `pad`.
    fn render(&self, pad: &str, enum_id: Option<&str>, out: &mut String) {
        let mut line = |text: String| {
            let _ = writeln!(out, "{pad}{text}");
        };
        match self {
            Self::Contents(bytes) => {
                let items: Vec<String> = bytes.iter().map(|byte| format!("0x{byte:02x}")).collect();
                line(format!("contents: [{}]", items.join(", ")));
            }
            Self::Uint { width, endian } => {
                let suffix = if *width > 1 {
                    endian.map_or("", KsyEndian::suffix)
                } else {
                    ""
                };
                match enum_id {
                    Some(id) => {
                        line(format!("type: u{width}{suffix}"));
                        line(format!("enum: {id}"));
                    }
                    None => line(format!("type: u{width}{suffix}")),
                }
            }
            Self::Str { encoding, size } => {
                line("type: str".to_owned());
                match size {
                    KsySize::Fixed(width) => line(format!("size: {width}")),
                    KsySize::Expr(expr) => line(format!("size: {}", expr.render())),
                    KsySize::Eos => line("size-eos: true".to_owned()),
                    KsySize::Terminator(byte) => {
                        line(format!("terminator: {byte}"));
                        line("include: false".to_owned());
                        line("consume: false".to_owned());
                    }
                }
                line(format!("encoding: {}", encoding.name()));
            }
            Self::Bytes(size) => match size {
                KsySize::Fixed(width) => line(format!("size: {width}")),
                KsySize::Expr(expr) => line(format!("size: {}", expr.render())),
                KsySize::Eos => line("size-eos: true".to_owned()),
                KsySize::Terminator(byte) => line(format!("terminator: {byte}")),
            },
            Self::Sub { type_id, size } => {
                line(format!("type: {type_id}"));
                match size {
                    Some(KsySize::Fixed(width)) => line(format!("size: {width}")),
                    Some(KsySize::Expr(expr)) => line(format!("size: {}", expr.render())),
                    Some(KsySize::Eos) => line("size-eos: true".to_owned()),
                    Some(KsySize::Terminator(byte)) => line(format!("terminator: {byte}")),
                    None => {}
                }
            }
        }
    }
}

impl KsyFile {
    /// O texto do `.ksy`.
    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str("meta:\n");
        let _ = writeln!(out, "  id: {}", self.id);
        if let Some(endian) = self.endian {
            let _ = writeln!(out, "  endian: {}", endian.suffix());
        }
        let _ = writeln!(out, "doc: {}", quote(&self.doc));
        out.push_str("seq:\n  - id: message\n");
        match (&self.dispatch, &self.fallback) {
            (Some(KsyDispatch::Opcode { cases, .. }), _) => {
                let selector = self.selector_expression();
                out.push_str("    type:\n");
                let _ = writeln!(out, "      switch-on: {selector}");
                out.push_str("      cases:\n");
                for (value, id) in cases {
                    let _ = writeln!(out, "        {value}: {id}");
                }
            }
            (Some(KsyDispatch::Key { index, cases, .. }), _) => {
                let selector = if *index == 0 { "selector" } else { "probe.token" };
                let _ = writeln!(out, "    type:\n      switch-on: {selector}\n      cases:");
                for (value, id) in cases {
                    let _ = writeln!(
                        out,
                        "        {}: {id}",
                        quote(&format!("\"{}\"", value.replace('"', "\\\"")))
                    );
                }
            }
            (None, Some(id)) => {
                let _ = writeln!(out, "    type: {id}");
            }
            (None, None) => out.push_str("    size-eos: true\n"),
        }
        match &self.dispatch {
            Some(KsyDispatch::Opcode {
                offset, width, endian, ..
            }) => {
                let suffix = if *width > 1 {
                    endian.map_or("", KsyEndian::suffix)
                } else {
                    ""
                };
                out.push_str("instances:\n  selector:\n");
                let _ = writeln!(out, "    pos: {offset}");
                let _ = writeln!(out, "    type: u{width}{suffix}");
            }
            Some(KsyDispatch::Key {
                index: 0, terminator, ..
            }) => {
                out.push_str("instances:\n  selector:\n    pos: 0\n    type: str\n");
                let _ = writeln!(out, "    terminator: {terminator}");
                out.push_str("    encoding: ASCII\n");
            }
            Some(KsyDispatch::Key { .. }) => {
                // Token depois do primeiro: a sonda lê do início e descarta os anteriores.
                out.push_str("instances:\n  probe:\n    pos: 0\n    type: key_probe\n");
            }
            None => {}
        }
        out.push_str("types:\n");
        for ksy in &self.types {
            let _ = writeln!(out, "  {}:", ksy.id);
            if let Some(doc) = &ksy.doc {
                let _ = writeln!(out, "    doc: {}", quote(doc));
            }
            out.push_str("    seq:\n");
            for item in &ksy.seq {
                let _ = writeln!(out, "      - id: {}", item.id);
                if let Some(doc) = &item.doc {
                    let _ = writeln!(out, "        doc: {}", quote(doc));
                }
                item.kind.render("        ", item.enum_id.as_deref(), &mut out);
                match &item.repeat {
                    Some(KsyRepeat::Eos) => out.push_str("        repeat: eos\n"),
                    Some(KsyRepeat::Count(field)) => {
                        let _ = writeln!(out, "        repeat: expr\n        repeat-expr: {field}");
                    }
                    None => {}
                }
            }
            if ksy.seq.is_empty() {
                out.push_str("      []\n");
            }
        }
        if let Some(KsyDispatch::Key { index, terminator, .. }) = &self.dispatch
            && *index > 0
        {
            out.push_str("  key_probe:\n    seq:\n      - id: skipped\n        type: str\n");
            let _ = writeln!(out, "        terminator: {terminator}\n        encoding: ASCII");
            let _ = writeln!(out, "        repeat: expr\n        repeat-expr: {index}");
            out.push_str("      - id: token\n        type: str\n");
            let _ = writeln!(out, "        terminator: {terminator}\n        encoding: ASCII");
        }
        if let Some(tlv) = &self.tlv {
            tlv.render(&mut out);
        }
        if !self.enums.is_empty() {
            out.push_str("enums:\n");
            for item in &self.enums {
                let _ = writeln!(out, "  {}:", item.id);
                for (value, name) in &item.values {
                    let _ = writeln!(out, "    {value}: {name}");
                }
            }
        }
        out
    }

    fn selector_expression(&self) -> String {
        match &self.dispatch {
            Some(KsyDispatch::Opcode { mask: Some(mask), .. }) => format!("selector & {mask}"),
            _ => "selector".to_owned(),
        }
    }
}

impl KsyTlv {
    fn tag_type(&self) -> String {
        match self.tag {
            TagForm::Fixed { width, endianness } => {
                let suffix = if width > 1 {
                    endianness.map_or("be", |e| endian_of(e).suffix())
                } else {
                    ""
                };
                format!("u{width}{suffix}")
            }
            TagForm::Base128 => "u1".to_owned(),
        }
    }

    fn render(&self, out: &mut String) {
        let _ = writeln!(
            out,
            "  {TLV_ITEMS}:\n    seq:\n      - id: items\n        type: {TLV_ITEM}\n        repeat: eos"
        );
        let _ = writeln!(
            out,
            "  {TLV_ITEM}:\n    seq:\n      - id: tag\n        type: {}",
            self.tag_type()
        );
        if self.tag == TagForm::Base128 {
            out.push_str("        repeat: until\n        repeat-until: _ < 128\n");
        }
        match self.length {
            LengthForm::Fixed { width, endianness } => {
                let suffix = if width > 1 {
                    endianness.map_or("be", |e| endian_of(e).suffix())
                } else {
                    ""
                };
                let _ = writeln!(out, "      - id: len\n        type: u{width}{suffix}");
            }
            LengthForm::ShortLong => {
                out.push_str("      - id: len_first\n        type: u1\n");
                for (extra, ty) in [(1, "u1"), (2, "u2be"), (4, "u4be")] {
                    let _ = writeln!(
                        out,
                        "      - id: len_ext_{extra}\n        type: {ty}\n        if: len_first == {}",
                        SHORT_LONG_THRESHOLD + extra
                    );
                }
                let _ = writeln!(
                    out,
                    "      - id: len_ext_3_high\n        type: u1\n        if: len_first == {0}\n      - id: len_ext_3_low\n        type: u2be\n        if: len_first == {0}",
                    SHORT_LONG_THRESHOLD + 3
                );
            }
        }
        out.push_str("      - id: value\n        size: len\n");
        let fixed_cases: Vec<String> = match self.tag {
            TagForm::Fixed { endianness, .. } => self
                .constructed
                .iter()
                .map(|raw| {
                    format!(
                        "            {}: {TLV_ITEMS}",
                        read_uint(raw, endianness.map(endian_of).or(Some(KsyEndian::Big))).unwrap_or(0)
                    )
                })
                .collect(),
            TagForm::Base128 => Vec::new(),
        };
        if !fixed_cases.is_empty() {
            out.push_str("        type:\n          switch-on: tag\n          cases:\n");
            for case in fixed_cases {
                let _ = writeln!(out, "{case}");
            }
        }
        if self.length == LengthForm::ShortLong {
            let ext = SHORT_LONG_THRESHOLD;
            let _ = writeln!(
                out,
                "    instances:\n      len:\n        value: 'len_first < {ext} ? len_first : (len_first == {} ? len_ext_1 : (len_first == {} ? len_ext_2 : (len_first == {} ? len_ext_3_high * 65536 + len_ext_3_low : len_ext_4)))'",
                ext + 1,
                ext + 2,
                ext + 3
            );
        }
    }
}

// --- Interpretador do modelo ---

/// Por que o modelo não leu uma mensagem até o fim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KsyError {
    /// Faltam bytes no campo.
    Truncated { field: String },
    /// Os bytes do campo não são o conteúdo fixo.
    Contents { field: String },
    /// Sobraram bytes depois do tipo.
    Trailing { left: usize },
    /// O tipo não existe no arquivo.
    UnknownType(String),
    /// A expressão de tamanho não dá um número válido.
    Size { field: String },
}

impl std::fmt::Display for KsyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Truncated { field } => write!(f, "field `{field}` is cut short"),
            Self::Contents { field } => write!(f, "field `{field}` differs from its fixed contents"),
            Self::Trailing { left } => write!(f, "{left} byte(s) left after the type"),
            Self::UnknownType(id) => write!(f, "unknown type `{id}`"),
            Self::Size { field } => write!(f, "invalid size expression on `{field}`"),
        }
    }
}

impl std::error::Error for KsyError {}

/// Maior aninhamento que o interpretador segue.
const INTERPRETER_MAX_DEPTH: usize = 64;

impl KsyFile {
    /// Se o tipo `type_id` é um caso do `switch` do tipo raiz (os demais ficam fora dele, só por nome).
    pub fn in_switch(&self, type_id: &str) -> bool {
        match &self.dispatch {
            Some(KsyDispatch::Opcode { cases, .. }) => cases.iter().any(|(_, id)| id == type_id),
            Some(KsyDispatch::Key { cases, .. }) => cases.iter().any(|(_, id)| id == type_id),
            None => self.fallback.as_deref() == Some(type_id),
        }
    }

    /// O tipo que o tipo raiz escolhe para a mensagem; `None` quando nenhum caso casa.
    pub fn dispatch_type(&self, bytes: &[u8]) -> Option<String> {
        match (&self.dispatch, &self.fallback) {
            (
                Some(KsyDispatch::Opcode {
                    offset,
                    width,
                    endian,
                    mask,
                    cases,
                }),
                _,
            ) => {
                let raw = read_uint(bytes.get(*offset..offset + width)?, endian.or(self.endian))?;
                let value = mask.map_or(raw, |mask| raw & mask);
                cases.iter().find(|(case, _)| *case == value).map(|(_, id)| id.clone())
            }
            (
                Some(KsyDispatch::Key {
                    index,
                    terminator,
                    cases,
                }),
                _,
            ) => {
                // O token de posição `index`; faltar um terminador antes dele é falha de leitura, como no Kaitai.
                let mut parts = bytes.split(|byte| byte == terminator);
                let token = String::from_utf8_lossy(parts.nth(*index)?);
                cases.iter().find(|(case, _)| *case == token).map(|(_, id)| id.clone())
            }
            (None, fallback) => fallback.clone(),
        }
    }

    /// Lê a mensagem como o tipo `type_id`; só vale quando o tipo chega ao fim dos bytes.
    pub fn parse(&self, type_id: &str, bytes: &[u8]) -> Result<(), KsyError> {
        self.parse_deep(type_id, bytes).map(|_| ())
    }

    /// Como [`parse`](Self::parse); devolve também o nível mais fundo de blocos TLV aninhados que a leitura seguiu
    /// (0 quando a mensagem não tem blocos).
    pub fn parse_deep(&self, type_id: &str, bytes: &[u8]) -> Result<usize, KsyError> {
        let ksy = self.find(type_id)?;
        let deepest = Cell::new(0);
        let used = self.parse_type(ksy, bytes, 0, &deepest)?;
        if used == bytes.len() {
            Ok(deepest.get())
        } else {
            Err(KsyError::Trailing {
                left: bytes.len() - used,
            })
        }
    }

    fn find(&self, type_id: &str) -> Result<&KsyType, KsyError> {
        self.types
            .iter()
            .find(|ksy| ksy.id == type_id)
            .ok_or_else(|| KsyError::UnknownType(type_id.to_owned()))
    }

    /// Lê um tipo no início de `stream`; devolve quantos bytes ele consumiu.
    fn parse_type(&self, ksy: &KsyType, stream: &[u8], depth: usize, deepest: &Cell<usize>) -> Result<usize, KsyError> {
        let mut at = 0;
        let mut values: HashMap<&str, u64> = HashMap::new();
        for item in &ksy.seq {
            let times = match &item.repeat {
                None => Some(1),
                Some(KsyRepeat::Count(field)) => Some(
                    usize::try_from(
                        *values
                            .get(field.as_str())
                            .ok_or_else(|| KsyError::Size { field: item.id.clone() })?,
                    )
                    .map_err(|_| KsyError::Size { field: item.id.clone() })?,
                ),
                Some(KsyRepeat::Eos) => None,
            };
            let mut count = 0;
            while times.is_none_or(|times| count < times) && (times.is_some() || at < stream.len()) {
                let used = self.parse_item(item, &stream[at..], &mut values, depth, deepest)?;
                at += used;
                count += 1;
                if used == 0 && times.is_none() {
                    break;
                }
            }
        }
        Ok(at)
    }

    fn parse_item<'t>(
        &self,
        item: &'t KsySeq,
        rest: &[u8],
        values: &mut HashMap<&'t str, u64>,
        depth: usize,
        deepest: &Cell<usize>,
    ) -> Result<usize, KsyError> {
        let truncated = || KsyError::Truncated { field: item.id.clone() };
        let sized = |size: &KsySize, values: &HashMap<&str, u64>| -> Result<usize, KsyError> {
            match size {
                KsySize::Fixed(width) => Ok(*width),
                KsySize::Eos => Ok(rest.len()),
                KsySize::Expr(expr) => {
                    let base = values
                        .get(expr.field.as_str())
                        .ok_or_else(|| KsyError::Size { field: item.id.clone() })?;
                    let total =
                        i128::from(*base) * i128::from(expr.scale) + i128::from(expr.delta) - expr.minus as i128;
                    usize::try_from(total).map_err(|_| KsyError::Size { field: item.id.clone() })
                }
                KsySize::Terminator(byte) => Ok(rest
                    .iter()
                    .position(|candidate| candidate == byte)
                    .unwrap_or(rest.len())),
            }
        };
        match &item.kind {
            KsyKind::Contents(expected) => {
                let found = rest.get(..expected.len()).ok_or_else(truncated)?;
                if found == expected.as_slice() {
                    Ok(expected.len())
                } else {
                    Err(KsyError::Contents { field: item.id.clone() })
                }
            }
            KsyKind::Uint { width, endian } => {
                let raw = rest.get(..*width).ok_or_else(truncated)?;
                if let Some(value) = read_uint(raw, endian.or(self.endian)) {
                    values.insert(item.id.as_str(), value);
                }
                Ok(*width)
            }
            KsyKind::Str { size, .. } | KsyKind::Bytes(size) => {
                let width = sized(size, values)?;
                rest.get(..width).ok_or_else(truncated)?;
                // O terminador não é consumido: o campo seguinte o lê.
                Ok(width)
            }
            KsyKind::Sub { type_id, size } => {
                if type_id == TLV_ITEMS {
                    let tlv = self
                        .tlv
                        .as_ref()
                        .ok_or_else(|| KsyError::UnknownType(type_id.clone()))?;
                    let width = size.as_ref().map_or(Ok(rest.len()), |size| sized(size, values))?;
                    let slice = rest.get(..width).ok_or_else(truncated)?;
                    tlv.parse_items(slice, depth, &item.id, deepest)?;
                    return Ok(width);
                }
                let inner = self.find(type_id)?;
                match size {
                    Some(size) => {
                        let width = sized(size, values)?;
                        let slice = rest.get(..width).ok_or_else(truncated)?;
                        self.parse_type(inner, slice, depth + 1, deepest)?;
                        Ok(width)
                    }
                    None => self.parse_type(inner, rest, depth + 1, deepest),
                }
            }
        }
    }
}

impl KsyTlv {
    /// Todos os blocos de uma região, descendo nos construídos.
    fn parse_items(&self, region: &[u8], depth: usize, field: &str, deepest: &Cell<usize>) -> Result<(), KsyError> {
        if depth > INTERPRETER_MAX_DEPTH {
            return Err(KsyError::Size {
                field: field.to_owned(),
            });
        }
        let truncated = || KsyError::Truncated {
            field: field.to_owned(),
        };
        let mut at = 0;
        while at < region.len() {
            let tag_width = match self.tag {
                TagForm::Fixed { width, .. } => width,
                TagForm::Base128 => {
                    region[at..]
                        .iter()
                        .position(|byte| *byte < 0x80)
                        .ok_or_else(truncated)?
                        + 1
                }
            };
            let tag = region.get(at..at + tag_width).ok_or_else(truncated)?;
            at += tag_width;
            let (length_width, length) = match self.length {
                LengthForm::Fixed { width, endianness } => {
                    let raw = region.get(at..at + width).ok_or_else(truncated)?;
                    let order = Some(endian_of(endianness.unwrap_or(Endianness::Big)));
                    (width, read_uint(raw, order).ok_or_else(truncated)?)
                }
                LengthForm::ShortLong => {
                    let first = *region.get(at).ok_or_else(truncated)?;
                    if usize::from(first) < SHORT_LONG_THRESHOLD {
                        (1, u64::from(first))
                    } else {
                        let extra = usize::from(first) - SHORT_LONG_THRESHOLD;
                        if !(1..=SHORT_LONG_MAX_EXTENSION).contains(&extra) {
                            return Err(KsyError::Size {
                                field: field.to_owned(),
                            });
                        }
                        let raw = region.get(at + 1..at + 1 + extra).ok_or_else(truncated)?;
                        (
                            1 + extra,
                            raw.iter().fold(0u64, |acc, byte| (acc << 8) | u64::from(*byte)),
                        )
                    }
                }
            };
            at += length_width;
            let length = usize::try_from(length).map_err(|_| KsyError::Size {
                field: field.to_owned(),
            })?;
            let value = region
                .get(at..at.checked_add(length).ok_or_else(truncated)?)
                .ok_or_else(truncated)?;
            at += length;
            let descends = match self.tag {
                TagForm::Fixed { .. } => self.constructed.iter().any(|raw| raw == tag),
                TagForm::Base128 => false,
            };
            if descends {
                // O nível de um bloco construído é o dos blocos que ele contém.
                deepest.set(deepest.get().max(depth + 1));
                self.parse_items(value, depth + 1, field, deepest)?;
            }
        }
        Ok(())
    }
}

fn read_uint(raw: &[u8], endian: Option<KsyEndian>) -> Option<u64> {
    if raw.is_empty() || raw.len() > 8 {
        return None;
    }
    Some(match endian {
        Some(KsyEndian::Little) => raw.iter().rev().fold(0u64, |acc, byte| (acc << 8) | u64::from(*byte)),
        _ => raw.iter().fold(0u64, |acc, byte| (acc << 8) | u64::from(*byte)),
    })
}
