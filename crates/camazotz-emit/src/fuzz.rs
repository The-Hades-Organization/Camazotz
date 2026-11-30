//! Gramática de fuzzing (`emit fuzz`): `grammar.json` no formato de gramática JSON dos fuzzers baseados em gramática,
//! `fixups.json` com o que uma gramática livre de contexto não expressa (tamanhos, contadores, checksums, tamanhos de
//! blocos aninhados) e `README.md` com as regras do formato.

use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;

use camazotz_spec::{
    ChecksumAlgorithm, ChecksumPosition, Direction, Endianness, Field, FieldRule, JsonClass, JsonField,
    JsonTimestampFormat, JsonType, LengthForm, MessageBody, NodeClass, Occurs, SemanticClass, SizeRule, SizeSpan, Spec,
    Structure, StructureNode, StructureShape, TagForm, normalized_path, parent_path, path_steps,
};

use crate::layout::{Emitted, FieldStep, Kind, Layout, Step, layouts};
use crate::simulator::GeneratedFile;

/// Faixa aceita de `--max-depth`.
pub const FUZZ_MAX_DEPTH_RANGE: std::ops::RangeInclusive<usize> = 1..=64;
/// Profundidade padrão de blocos aninhados.
pub const FUZZ_DEFAULT_MAX_DEPTH: usize = 16;
/// Teto de transições de uma sequência de `<session>`.
pub const FUZZ_MAX_SESSION_STEPS: usize = 32;
/// Documentos JSON montados do esquema de um corpo.
const MAX_JSON_DOCUMENTS: usize = 8;
/// Registros de uma lista: de 0 a este número.
const MAX_RECORDS: usize = 8;
/// Blocos de uma tag que se repete: de 0 a este número.
const MAX_REPEATED_BLOCKS: usize = 3;
/// Alternativas de valor de uma enumeração (somadas) para que o valor aleatório fique com cerca de 1 em 10.
const ENUMERATION_LITERAL_SHARE: usize = 9;
/// Tamanho de um valor longo de bloco, acima do teto da forma curta de comprimento (127).
const LONG_VALUE_LEN: usize = 130;
/// Marcas (fora do Latin-1) que cercam o valor de um bloco; o fixup `tlv` as troca pelo comprimento.
const VALUE_OPEN: &str = "\u{e000}";
const VALUE_CLOSE: &str = "\u{e001}";

#[derive(Debug, Clone, Copy)]
pub struct FuzzOptions {
    pub direction: Direction,
    pub max_depth: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub enum FuzzError {
    NoMessage,
    MaxDepth(usize),
}

impl std::fmt::Display for FuzzError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoMessage => f.write_str("specification has no message type"),
            Self::MaxDepth(value) => write!(
                f,
                "--max-depth {value} is outside {} to {}",
                FUZZ_MAX_DEPTH_RANGE.start(),
                FUZZ_MAX_DEPTH_RANGE.end()
            ),
        }
    }
}

impl std::error::Error for FuzzError {}

/// Ordem de aplicação dos fixups: blocos aninhados, contagens, tamanhos, contadores e, por último, checksums.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum FixupOrder {
    Blocks,
    Count,
    Size,
    Counter,
    Checksum,
}

struct Fixup {
    order: FixupOrder,
    json: String,
}

/// Gramática em construção: nonterminais na ordem em que nascem.
#[derive(Default)]
struct Grammar {
    rules: Vec<(String, Vec<Vec<String>>)>,
    names: HashSet<String>,
}

impl Grammar {
    /// Define `<name>` se ainda não existe; devolve o símbolo.
    fn define(&mut self, name: &str, alternatives: impl FnOnce() -> Vec<Vec<String>>) -> String {
        let symbol = format!("<{name}>");
        if self.names.insert(symbol.clone()) {
            let alternatives = alternatives();
            self.rules.push((symbol.clone(), alternatives));
        }
        symbol
    }

    fn byte(&mut self) -> String {
        self.define("byte", || (0..=255u8).map(|byte| literal(&[byte])).collect())
    }

    fn printable(&mut self) -> String {
        self.define("printable", || (0x21..=0x7eu8).map(|byte| literal(&[byte])).collect())
    }

    fn alnum(&mut self) -> String {
        self.define("alnum", || {
            (b'0'..=b'9')
                .chain(b'a'..=b'z')
                .chain(b'A'..=b'Z')
                .map(|byte| literal(&[byte]))
                .collect()
        })
    }

    fn digit(&mut self) -> String {
        self.define("digit", || (b'0'..=b'9').map(|byte| literal(&[byte])).collect())
    }

    fn render(&self) -> String {
        let mut out = String::from("{\n");
        for (position, (name, alternatives)) in self.rules.iter().enumerate() {
            let body: Vec<String> = alternatives
                .iter()
                .map(|symbols| {
                    format!(
                        "[{}]",
                        symbols.iter().map(|s| json_string(s)).collect::<Vec<_>>().join(", ")
                    )
                })
                .collect();
            let comma = if position + 1 == self.rules.len() { "" } else { "," };
            let _ = writeln!(out, "  {}: [{}]{comma}", json_string(name), body.join(", "));
        }
        out.push('}');
        out.push('\n');
        out
    }
}

/// Cada byte vira um ponto de código (Latin-1). Um terminal que pareceria um nonterminal (`<...>`) é partido em dois.
fn literal(bytes: &[u8]) -> Vec<String> {
    let text: String = bytes.iter().map(|byte| char::from(*byte)).collect();
    if bytes.len() >= 2 && text.starts_with('<') && text.ends_with('>') {
        let (head, tail) = text.split_at(1);
        return vec![head.to_owned(), tail.to_owned()];
    }
    vec![text]
}

fn json_string(text: &str) -> String {
    let mut out = String::from("\"");
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            ' '..='~' => out.push(character),
            other => {
                let _ = write!(out, "\\u{:04x}", u32::from(other));
            }
        }
    }
    out.push('"');
    out
}

/// Os bytes de um número de `width` bytes (até 8) na ordem do campo.
fn number_bytes(value: u64, width: usize, endianness: Endianness) -> Vec<u8> {
    let width = width.min(8);
    match endianness {
        Endianness::Big => value.to_be_bytes()[8 - width..].to_vec(),
        Endianness::Little => value.to_le_bytes()[..width].to_vec(),
    }
}

fn endianness_name(endianness: Endianness) -> &'static str {
    match endianness {
        Endianness::Big => "big",
        Endianness::Little => "little",
    }
}

/// Saída do gerador de fuzz para uma especificação.
pub fn generate_fuzz(spec: &Spec, options: &FuzzOptions) -> Result<Emitted, FuzzError> {
    if !FUZZ_MAX_DEPTH_RANGE.contains(&options.max_depth) {
        return Err(FuzzError::MaxDepth(options.max_depth));
    }
    let all = layouts(spec);
    if all.is_empty() {
        return Err(FuzzError::NoMessage);
    }
    let selected: Vec<&Layout<'_>> = all
        .iter()
        .filter(|layout| layout.message.direction == options.direction)
        .collect();
    if selected.is_empty() {
        return Err(FuzzError::NoMessage);
    }

    let mut builder = Builder {
        spec,
        options,
        grammar: Grammar::default(),
        rules_kept: 0,
    };
    let mut fixups: BTreeMap<String, Vec<Fixup>> = BTreeMap::new();
    let mut message_symbols = Vec::new();
    for layout in &selected {
        let (symbol, entries) = builder.message(layout);
        message_symbols.push(symbol.clone());
        if !entries.is_empty() {
            fixups.insert(symbol, entries);
        }
    }
    let session = builder.session(&all);
    let mut starts = Vec::new();
    if session.is_some() {
        starts.push(vec!["<session>".to_owned()]);
    }
    starts.push(vec!["<message>".to_owned()]);
    let mut grammar = Grammar::default();
    grammar.rules.push(("<start>".to_owned(), starts));
    grammar.names.insert("<start>".to_owned());
    if let Some(rules) = session {
        for (name, alternatives) in rules {
            grammar.names.insert(name.clone());
            grammar.rules.push((name, alternatives));
        }
    }
    grammar.rules.push((
        "<message>".to_owned(),
        message_symbols.iter().map(|symbol| vec![symbol.clone()]).collect(),
    ));
    grammar.rules.extend(builder.grammar.rules);

    Ok(Emitted {
        files: vec![
            GeneratedFile {
                path: "grammar.json".to_owned(),
                contents: grammar.render(),
                write_once: false,
            },
            GeneratedFile {
                path: "fixups.json".to_owned(),
                contents: render_fixups(&fixups),
                write_once: false,
            },
            GeneratedFile {
                path: "README.md".to_owned(),
                contents: render_readme(spec, options, selected.len(), builder.rules_kept),
                write_once: false,
            },
        ],
        rules_kept: builder.rules_kept,
        machines_kept: 0,
    })
}

struct Builder<'a> {
    spec: &'a Spec,
    options: &'a FuzzOptions,
    grammar: Grammar,
    /// Regras de campo que viram só valor aleatório (a gramática não tem contexto de requisição, sessão ou relógio).
    rules_kept: usize,
}

impl<'a> Builder<'a> {
    fn message(&mut self, layout: &Layout<'a>) -> (String, Vec<Fixup>) {
        let mut symbols = Vec::new();
        let mut fixups = Vec::new();
        self.steps(layout, &layout.steps, &mut symbols, &mut fixups);
        self.rules_kept += layout.omitted.len();
        fixups.sort_by_key(|fixup| fixup.order);
        let symbol = self.grammar.define(&layout.ident, || vec![symbols]);
        (symbol, fixups)
    }

    fn steps(&mut self, layout: &Layout<'a>, steps: &[Step<'a>], out: &mut Vec<String>, fixups: &mut Vec<Fixup>) {
        for step in steps {
            match step {
                Step::Lead(count) => {
                    let symbol = self.random_byte(layout.textual);
                    out.extend(std::iter::repeat_n(symbol, *count));
                }
                Step::Field(field) => self.field(layout, field, out, fixups),
                Step::Window(window) => self.steps(layout, &window.steps, out, fixups),
                Step::Structure(field, structure) => {
                    self.field_fixups(layout, field, fixups);
                    self.structure(layout, field, structure, out, fixups);
                }
                Step::Body(field, body) => {
                    self.field_fixups(layout, field, fixups);
                    self.body(layout, field, body, out);
                }
                Step::Rest => {}
            }
        }
    }

    fn random_byte(&mut self, textual: bool) -> String {
        if textual {
            self.grammar.printable()
        } else {
            self.grammar.byte()
        }
    }

    fn field(&mut self, layout: &Layout<'a>, step: &FieldStep<'a>, out: &mut Vec<String>, fixups: &mut Vec<Fixup>) {
        self.field_fixups(layout, step, fixups);
        let field = step.field;
        let width = field.width;
        if let Some(bytes) = opcode_literal(layout, field) {
            out.extend(literal(&bytes));
            return;
        }
        if step.sensitive.is_some() {
            let symbol = self.random_byte(layout.textual);
            out.extend(std::iter::repeat_n(symbol, width));
            return;
        }
        match (&step.kind, &field.semantics) {
            (Kind::Constant(value), _) => out.extend(literal(value)),
            (_, SemanticClass::Variants { values }) => {
                let name = format!("{}_{}", layout.ident, step.name);
                let symbol = self
                    .grammar
                    .define(&name, || values.iter().map(|value| literal(value)).collect());
                out.push(symbol);
            }
            (Kind::Number, SemanticClass::Enumeration { values }) => {
                let name = format!("{}_{}", layout.ident, step.name);
                let byte = self.grammar.byte();
                let symbol = self.grammar.define(&name, || {
                    let repeats = (ENUMERATION_LITERAL_SHARE / values.len().max(1)).max(1);
                    let mut alternatives = Vec::new();
                    for value in values {
                        for _ in 0..repeats {
                            alternatives.push(literal(&number_bytes(*value, width, field.endianness)));
                        }
                    }
                    alternatives.push(vec![byte; width]);
                    alternatives
                });
                out.push(symbol);
            }
            (Kind::DecimalText, _) => {
                let digit = self.grammar.digit();
                out.extend(std::iter::repeat_n(digit, width));
            }
            (Kind::Delimited(_), _) => {
                let symbol = self.grammar.alnum();
                out.extend(std::iter::repeat_n(symbol, width));
            }
            (Kind::Text(_), _) => {
                let symbol = self.grammar.printable();
                out.extend(std::iter::repeat_n(symbol, width));
            }
            (Kind::Number | Kind::Bytes, _) => {
                let symbol = self.random_byte(layout.textual);
                out.extend(std::iter::repeat_n(symbol, width));
            }
        }
    }

    /// Fixups do campo: o que a especificação diz dele e a gramática não escreve.
    fn field_fixups(&mut self, layout: &Layout<'a>, step: &FieldStep<'a>, fixups: &mut Vec<Fixup>) {
        let field = step.field;
        let format = if step.kind == Kind::DecimalText {
            ", \"format\": \"ascii_decimal\""
        } else {
            ""
        };
        let head = |field: &Field| {
            format!(
                "\"offset\": {}, \"width\": {}, \"endianness\": \"{}\"",
                field.offset,
                field.width,
                endianness_name(field.endianness)
            )
        };
        if let Some((size_index, rule)) = step.measured_by {
            let size = &layout.message.fields[size_index];
            fixups.push(Fixup {
                order: FixupOrder::Size,
                json: format!(
                    "{{{}, \"rule\": {}, \"measures\": {{\"offset\": {}, \"width\": {}}}}}",
                    head(size),
                    size_rule_json(rule),
                    field.offset,
                    field.width
                ),
            });
        }
        if step.sensitive.is_some() {
            return;
        }
        match field.rule {
            Some(FieldRule::Size(rule)) if rule.span != SizeSpan::NextField => fixups.push(Fixup {
                order: FixupOrder::Size,
                json: format!("{{{}{format}, \"rule\": {}}}", head(field), size_rule_json(rule)),
            }),
            Some(FieldRule::Counter(rule)) => {
                let mut json = String::from("{\"kind\": \"counter\"");
                if let Some(value) = rule.step {
                    let _ = write!(json, ", \"step\": {value}");
                }
                if let Some(value) = rule.wrap {
                    let _ = write!(json, ", \"wrap\": {value}");
                }
                let _ = write!(json, ", \"shared_across_types\": {}}}", rule.shared_across_types);
                fixups.push(Fixup {
                    order: FixupOrder::Counter,
                    json: format!("{{{}{format}, \"rule\": {json}}}", head(field)),
                });
            }
            Some(FieldRule::Checksum(rule)) => {
                let algorithm = match rule.algorithm {
                    ChecksumAlgorithm::Sum { bits } => format!("{{\"type\": \"sum\", \"bits\": {bits}}}"),
                    ChecksumAlgorithm::TwosComplementSum { bits } => {
                        format!("{{\"type\": \"twos_complement_sum\", \"bits\": {bits}}}")
                    }
                    ChecksumAlgorithm::Xor => "{\"type\": \"xor\"}".to_owned(),
                    ChecksumAlgorithm::Crc(params) => format!(
                        "{{\"type\": \"crc\", \"width\": {}, \"poly\": {}, \"init\": {}, \"reflect_in\": {}, \
                         \"reflect_out\": {}, \"xor_out\": {}}}",
                        params.width, params.poly, params.init, params.reflect_in, params.reflect_out, params.xor_out
                    ),
                };
                let position = match rule.position {
                    ChecksumPosition::End => "end",
                    ChecksumPosition::Fixed => "fixed",
                };
                fixups.push(Fixup {
                    order: FixupOrder::Checksum,
                    json: format!(
                        "{{{}, \"rule\": {{\"kind\": \"checksum\", \"algorithm\": {algorithm}, \"start\": {}, \
                         \"position\": \"{position}\", \"endianness\": \"{}\"}}}}",
                        head(field),
                        rule.start,
                        endianness_name(rule.endianness)
                    ),
                });
            }
            Some(FieldRule::Size(_)) => self.rules_kept += 1,
            Some(FieldRule::Echo(_) | FieldRule::Timestamp(_) | FieldRule::SessionId(_)) => self.rules_kept += 1,
            None => {}
        }
    }

    fn structure(
        &mut self,
        layout: &Layout<'a>,
        step: &FieldStep<'a>,
        structure: &'a Structure,
        out: &mut Vec<String>,
        fixups: &mut Vec<Fixup>,
    ) {
        match &structure.shape {
            StructureShape::Tlv {
                tag,
                length,
                max_depth,
                nodes,
            } => {
                let depth = self.options.max_depth.min(*max_depth);
                let blocks = TlvGrammar {
                    layout: &layout.ident,
                    nodes,
                    depth,
                };
                let level = blocks.level(self, "");
                out.extend(level);
                let constructed: Vec<String> = nodes
                    .iter()
                    .filter(|node| node.constructed)
                    .map(|node| format!("\"{}\"", normalized_path(&node.path)))
                    .collect();
                fixups.push(Fixup {
                    order: FixupOrder::Blocks,
                    json: format!(
                        "{{\"offset\": {}, \"rule\": {{\"kind\": \"tlv\", \"tag\": {}, \"length\": {}, \
                         \"constructed\": [{}], \"open\": {}, \"close\": {}}}}}",
                        step.field.offset,
                        tag_json(*tag),
                        length_json(*length),
                        constructed.join(", "),
                        json_string(VALUE_OPEN),
                        json_string(VALUE_CLOSE)
                    ),
                });
            }
            StructureShape::Records { count_field, record } => {
                let width = record.iter().map(|field| field.offset + field.width).max().unwrap_or(0);
                let name = format!("{}_record", layout.ident);
                let record_symbol = self.grammar.define(&name, || vec![Vec::new()]);
                let mut symbols = Vec::new();
                for field in record {
                    self.record_field(field, &mut symbols);
                }
                self.replace(&record_symbol, vec![symbols]);
                let list_name = format!("{}_records", layout.ident);
                let list = self.grammar.define(&list_name, || {
                    (0..=MAX_RECORDS).map(|n| vec![record_symbol.clone(); n]).collect()
                });
                out.push(list);
                if let Some(index) = count_field {
                    let count = &layout.message.fields[*index];
                    fixups.push(Fixup {
                        order: FixupOrder::Count,
                        json: format!(
                            "{{\"offset\": {}, \"width\": {}, \"endianness\": \"{}\", \"rule\": {{\"kind\": \"count\", \
                             \"record_offset\": {}, \"record_width\": {width}}}}}",
                            count.offset,
                            count.width,
                            endianness_name(count.endianness),
                            step.field.offset
                        ),
                    });
                }
            }
        }
    }

    /// Troca as alternativas de um nonterminal já definido.
    fn replace(&mut self, symbol: &str, alternatives: Vec<Vec<String>>) {
        if let Some((_, current)) = self.grammar.rules.iter_mut().find(|(name, _)| name == symbol) {
            *current = alternatives;
        }
    }

    fn record_field(&mut self, field: &Field, out: &mut Vec<String>) {
        match &field.semantics {
            SemanticClass::Constant { value } if value.len() >= field.width && field.width > 0 => {
                out.extend(literal(&value[..field.width]));
            }
            _ => {
                let byte = self.grammar.byte();
                out.extend(std::iter::repeat_n(byte, field.width));
            }
        }
    }

    fn body(&mut self, layout: &Layout<'a>, step: &FieldStep<'a>, body: &'a MessageBody, out: &mut Vec<String>) {
        if step.sensitive.is_some() {
            let printable = self.grammar.printable();
            out.extend(std::iter::repeat_n(printable, step.field.width));
            return;
        }
        let documents = json_documents(body.schema.json_fields());
        let name = format!("{}_body", layout.ident);
        let symbol = self.grammar.define(&name, || {
            documents.iter().map(|document| literal(document.as_bytes())).collect()
        });
        out.push(symbol);
    }

    /// `<session>`: caminhos da máquina de estados a partir do estado inicial, até `FUZZ_MAX_SESSION_STEPS`
    /// transições. Só as mensagens da direção pedida viram símbolos; as da outra direção são passos em silêncio.
    fn session(&mut self, all: &[Layout<'a>]) -> Option<Vec<(String, Vec<Vec<String>>)>> {
        let machine = self.spec.states.as_ref()?;
        let symbol_of = |id: &str| -> Option<String> {
            all.iter()
                .find(|layout| layout.message.id == id)
                .map(|layout| format!("<{}>", layout.ident))
        };
        let direction_of = |id: &str| {
            all.iter()
                .find(|layout| layout.message.id == id)
                .map(|l| l.message.direction)
        };
        let state_name = |state: &str, left: usize| format!("<session_{}_{left}>", crate::layout::snake(state));
        let mut rules: Vec<(String, Vec<Vec<String>>)> = Vec::new();
        let mut seen = HashSet::new();
        let mut pending = vec![(machine.initial.clone(), FUZZ_MAX_SESSION_STEPS)];
        let mut any_message = false;
        while let Some((state, left)) = pending.pop() {
            let name = state_name(&state, left);
            if !seen.insert(name.clone()) {
                continue;
            }
            let mut alternatives = vec![Vec::new()];
            if left > 0 {
                for transition in machine.transitions.iter().filter(|t| t.from == state) {
                    let Some(direction) = direction_of(&transition.message_type) else {
                        continue;
                    };
                    let next = state_name(&transition.to, left - 1);
                    pending.push((transition.to.clone(), left - 1));
                    if direction == self.options.direction {
                        let Some(message) = symbol_of(&transition.message_type) else {
                            continue;
                        };
                        any_message = true;
                        alternatives.push(vec![message, next]);
                    } else {
                        alternatives.push(vec![next]);
                    }
                }
            }
            rules.push((name, alternatives));
        }
        if !any_message {
            return None;
        }
        // `<session>` é o primeiro; o resto na ordem de descoberta.
        let first = state_name(&machine.initial, FUZZ_MAX_SESSION_STEPS);
        rules.sort_by_key(|(name, _)| name != &first);
        let mut out = vec![("<session>".to_owned(), vec![vec![first]])];
        out.extend(rules);
        Some(out)
    }
}

/// Valor do opcode quando o campo é o do opcode do tipo.
fn opcode_literal(layout: &Layout<'_>, field: &Field) -> Option<Vec<u8>> {
    let opcode = layout.message.opcode?;
    (field.offset == opcode.offset && field.width == opcode.width && field.width <= 8)
        .then(|| number_bytes(opcode.value, opcode.width, opcode.endianness))
}

fn size_rule_json(rule: SizeRule) -> String {
    let span = match rule.span {
        SizeSpan::WholeMessage => "whole_message",
        SizeSpan::AfterField => "after_field",
        SizeSpan::NextField => "next_field",
    };
    format!(
        "{{\"kind\": \"size\", \"span\": \"{span}\", \"scale\": {}, \"delta\": {}}}",
        rule.scale, rule.delta
    )
}

fn tag_json(tag: TagForm) -> String {
    match tag {
        TagForm::Fixed { width, endianness } => form_json(width, endianness),
        TagForm::Base128 => "{\"form\": \"base128\"}".to_owned(),
    }
}

fn length_json(length: LengthForm) -> String {
    match length {
        LengthForm::Fixed { width, endianness } => form_json(width, endianness),
        LengthForm::ShortLong => "{\"form\": \"short_long\"}".to_owned(),
    }
}

fn form_json(width: usize, endianness: Option<Endianness>) -> String {
    let endianness = endianness.unwrap_or(Endianness::Big);
    format!(
        "{{\"form\": \"fixed\", \"width\": {width}, \"endianness\": \"{}\"}}",
        endianness_name(endianness)
    )
}

/// Blocos TLV como nonterminais por nível: cada caminho de nó tem o seu, a profundidade corta onde `--max-depth` manda.
struct TlvGrammar<'s> {
    layout: &'s str,
    nodes: &'s [StructureNode],
    depth: usize,
}

impl TlvGrammar<'_> {
    /// Símbolos de um nível: os filhos do caminho `parent` ("" é a raiz), na ordem em que a especificação os lista.
    fn level(&self, builder: &mut Builder<'_>, parent: &str) -> Vec<String> {
        let mut out = Vec::new();
        for node in self.children(parent) {
            let block = self.block(builder, node);
            let normalized = normalized_path(&node.path);
            let name = format!(
                "{}_blocks_{}",
                self.layout,
                normalized.trim_start_matches('/').replace('/', "_")
            );
            let occurrences: Vec<Vec<String>> = match node.occurs.unwrap_or(Occurs::One) {
                Occurs::One => vec![vec![block]],
                Occurs::Optional => vec![Vec::new(), vec![block]],
                Occurs::Many => (0..=MAX_REPEATED_BLOCKS).map(|n| vec![block.clone(); n]).collect(),
            };
            if occurrences.len() == 1 {
                out.extend(occurrences.into_iter().flatten());
            } else {
                out.push(builder.grammar.define(&name, || occurrences));
            }
        }
        out
    }

    fn children(&self, parent: &str) -> Vec<&StructureNode> {
        self.nodes
            .iter()
            .filter(|node| {
                let steps = path_steps(&node.path).map_or(0, |steps| steps.len());
                steps <= self.depth && normalized_path(&parent_path(&node.path).unwrap_or_default()) == parent
            })
            .collect()
    }

    /// `<..._blk_30>` = tag, marca de abertura, valor, marca de fechamento.
    fn block(&self, builder: &mut Builder<'_>, node: &StructureNode) -> String {
        let normalized = normalized_path(&node.path);
        let name = format!(
            "{}_blk_{}",
            self.layout,
            normalized.trim_start_matches('/').replace('/', "_")
        );
        let symbol = format!("<{name}>");
        if builder.grammar.names.contains(&symbol) {
            return symbol;
        }
        builder.grammar.names.insert(symbol.clone());
        let tag_hex = normalized.rsplit('/').next().unwrap_or_default();
        let tag: Vec<u8> = (0..tag_hex.len() / 2)
            .filter_map(|at| u8::from_str_radix(&tag_hex[at * 2..at * 2 + 2], 16).ok())
            .collect();
        let mut symbols = literal(&tag);
        symbols.push(VALUE_OPEN.to_owned());
        let at_limit = path_steps(&node.path).map_or(0, |steps| steps.len()) >= self.depth;
        if node.constructed {
            if !at_limit {
                symbols.extend(self.level(builder, &normalized));
            }
        } else {
            symbols.push(self.leaf(builder, node, &name));
        }
        symbols.push(VALUE_CLOSE.to_owned());
        builder.grammar.rules.push((symbol.clone(), vec![symbols]));
        symbol
    }

    /// O valor de uma folha, como um nonterminal de alternativas (cada uma já com o tamanho dela).
    fn leaf(&self, builder: &mut Builder<'_>, node: &StructureNode, block: &str) -> String {
        let byte = builder.grammar.byte();
        let printable = builder.grammar.printable();
        let range = node
            .length_range
            .map_or((0, 4), |range| (range.min.min(256), range.max.min(256)));
        let mut alternatives: Vec<Vec<String>> = Vec::new();
        match &node.class {
            Some(NodeClass::Constant { value }) => alternatives.push(literal(value)),
            Some(NodeClass::Enumeration { values }) => {
                alternatives.extend(values.iter().map(|value| literal(value)));
            }
            class => {
                let filler = if matches!(class, Some(NodeClass::String { .. })) {
                    printable
                } else {
                    byte
                };
                for length in [range.0, range.1] {
                    alternatives.push(vec![filler.clone(); length]);
                }
                if matches!(class, Some(NodeClass::Unknown) | Some(NodeClass::String { .. }) | None)
                    && range.1 < LONG_VALUE_LEN
                {
                    alternatives.push(vec![filler; LONG_VALUE_LEN]);
                }
            }
        }
        alternatives.dedup();
        builder.grammar.define(&format!("{block}_value"), || alternatives)
    }
}

/// Até `MAX_JSON_DOCUMENTS` documentos montados do esquema: constantes e valores de enumeração do esquema e
/// marcadores tipados no resto; campos opcionais entram nos documentos de índice ímpar.
fn json_documents(fields: &[JsonField]) -> Vec<String> {
    let mut documents: Vec<String> = Vec::new();
    for index in 0..MAX_JSON_DOCUMENTS {
        let mut root = JsonNode::Object(Vec::new());
        for field in fields {
            if field.optional && index % 2 == 0 {
                continue;
            }
            let Some(path) = parse_json_path(&field.path) else {
                continue;
            };
            let leaf = json_leaf(field, index);
            root.insert(&path, leaf);
        }
        let text = root.render();
        if !documents.contains(&text) {
            documents.push(text);
        }
    }
    documents
}

#[derive(Debug)]
enum JsonStep {
    Key(String),
    Items,
}

/// `$.a.b`, `$["a b"]`, `$.rows[].v`.
fn parse_json_path(path: &str) -> Option<Vec<JsonStep>> {
    let mut rest = path.strip_prefix('$')?;
    let mut steps = Vec::new();
    while !rest.is_empty() {
        if let Some(tail) = rest.strip_prefix("[]") {
            steps.push(JsonStep::Items);
            rest = tail;
        } else if let Some(tail) = rest.strip_prefix("[\"") {
            let end = tail.find("\"]")?;
            steps.push(JsonStep::Key(tail[..end].to_owned()));
            rest = &tail[end + 2..];
        } else {
            let tail = rest.strip_prefix('.')?;
            let end = tail.find(['.', '[']).unwrap_or(tail.len());
            steps.push(JsonStep::Key(tail[..end].to_owned()));
            rest = &tail[end..];
        }
    }
    Some(steps)
}

#[derive(Debug)]
enum JsonNode {
    Object(Vec<(String, JsonNode)>),
    Array(Vec<JsonNode>),
    Leaf(String),
}

impl JsonNode {
    fn insert(&mut self, path: &[JsonStep], leaf: String) {
        let Some((step, rest)) = path.split_first() else {
            *self = JsonNode::Leaf(leaf);
            return;
        };
        match (step, &mut *self) {
            (JsonStep::Key(key), JsonNode::Object(entries)) => {
                let position = match entries.iter().position(|(name, _)| name == key) {
                    Some(position) => position,
                    None => {
                        let empty = match rest.first() {
                            Some(JsonStep::Items) => JsonNode::Array(Vec::new()),
                            Some(JsonStep::Key(_)) => JsonNode::Object(Vec::new()),
                            None => JsonNode::Leaf("null".to_owned()),
                        };
                        entries.push((key.clone(), empty));
                        entries.len() - 1
                    }
                };
                entries[position].1.insert(rest, leaf);
            }
            (JsonStep::Items, JsonNode::Array(items)) => {
                if items.is_empty() {
                    items.push(match rest.first() {
                        Some(JsonStep::Key(_)) => JsonNode::Object(Vec::new()),
                        Some(JsonStep::Items) => JsonNode::Array(Vec::new()),
                        None => JsonNode::Leaf("null".to_owned()),
                    });
                }
                items[0].insert(rest, leaf);
            }
            // Caminho que contradiz um anterior (objeto e lista na mesma posição): o primeiro vence.
            _ => {}
        }
    }

    fn render(&self) -> String {
        match self {
            Self::Object(entries) => format!(
                "{{{}}}",
                entries
                    .iter()
                    .map(|(key, node)| format!("{}:{}", json_string_utf8(key), node.render()))
                    .collect::<Vec<_>>()
                    .join(",")
            ),
            Self::Array(items) => format!("[{}]", items.iter().map(Self::render).collect::<Vec<_>>().join(",")),
            Self::Leaf(text) => text.clone(),
        }
    }
}

/// Texto JSON de uma cadeia (acentos ficam como estão: a gramática os escreve em UTF-8).
fn json_string_utf8(text: &str) -> String {
    let mut out = String::from("\"");
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            control if u32::from(control) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", u32::from(control));
            }
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

// `is_multiple_of` exige Rust 1.90 e o MSRV do workspace é 1.88.
#[allow(clippy::manual_is_multiple_of)]
fn json_leaf(field: &JsonField, index: usize) -> String {
    match &field.semantics {
        JsonClass::Constant { value } => return value.to_string(),
        JsonClass::Enumeration { values } if !values.is_empty() => return values[index % values.len()].to_string(),
        JsonClass::Counter { .. } => return index.to_string(),
        JsonClass::Timestamp { format } | JsonClass::TimestampOffset { format, .. } => {
            return match format {
                JsonTimestampFormat::EpochSeconds => "1700000000".to_owned(),
                JsonTimestampFormat::EpochMillis => "1700000000000".to_owned(),
                JsonTimestampFormat::DateDmy => "\"01/01/2000\"".to_owned(),
                JsonTimestampFormat::TimeHms => "\"00:00:00\"".to_owned(),
                JsonTimestampFormat::Iso8601 => "\"2000-01-01T00:00:00Z\"".to_owned(),
            };
        }
        _ => {}
    }
    let low = field.range.map_or(0.0, |range| range.min);
    let length = field.length.map_or(1, |range| range.min.max(1)).min(64);
    match field.json_type {
        JsonType::Null | JsonType::Mixed => "null".to_owned(),
        JsonType::Bool => (index % 2 == 0).to_string(),
        JsonType::Integer => format!("{}", (low as i64).saturating_add(index as i64)),
        JsonType::Number if low.is_finite() => format!("{:.1}", low + index as f64),
        JsonType::Number => "0.0".to_owned(),
        JsonType::String => format!("\"{}\"", "x".repeat(length)),
        JsonType::Array => "[]".to_owned(),
        JsonType::Object => "{}".to_owned(),
    }
}

fn render_fixups(fixups: &BTreeMap<String, Vec<Fixup>>) -> String {
    let mut out = String::from("[\n");
    let total = fixups.len();
    for (position, (message, entries)) in fixups.iter().enumerate() {
        let body: Vec<String> = entries.iter().map(|fixup| format!("      {}", fixup.json)).collect();
        let comma = if position + 1 == total { "" } else { "," };
        let _ = write!(
            out,
            "  {{\"message\": {}, \"fixups\": [\n{}\n  ]}}{comma}\n",
            json_string(message),
            body.join(",\n")
        );
    }
    out.push_str("]\n");
    out
}

fn render_readme(spec: &Spec, options: &FuzzOptions, messages: usize, kept: usize) -> String {
    let direction = match options.direction {
        Direction::ClientToDevice => "client_to_device",
        Direction::DeviceToClient => "device_to_client",
    };
    let session = if spec.states.is_some() {
        format!(
            "`<session>` expands to a path of the state machine, at most {FUZZ_MAX_SESSION_STEPS} transitions; only the \
             messages of `{direction}` are symbols, the others are silent steps."
        )
    } else {
        "The specification has no state machine, so there is no `<session>`.".to_owned()
    };
    format!(
        "# Fuzzing grammar of `{name}`\n\n\
         Generated by `camazotz emit fuzz`: {messages} message type(s) of direction `{direction}`; {kept} rule(s) of the \
         specification are random values here (echo, timestamp, session id and bytes the specification does not \
         describe).\n\n\
         ## Files\n\n\
         - `grammar.json`: the grammar. An object whose keys are nonterminals in angle brackets, each mapped to a list \
         of alternatives; an alternative is a list of symbols (an empty list is the empty string). A symbol in angle \
         brackets is a nonterminal, any other string is a terminal. The start symbol is `<start>`.\n\
         - `fixups.json`: what a context-free grammar cannot say, per message nonterminal.\n\n\
         {session}\n\n\
         ## Rules\n\n\
         - **Bytes.** A terminal is a JSON string whose code points are between U+0000 and U+00FF; each code point is \
         one byte (Latin-1). Encode the output as Latin-1, not UTF-8. The two markers U+E000 and U+E001 are the only \
         exception: they surround the value of a nested block and the `tlv` fixup removes them.\n\
         - **Fixups.** Apply them to a generated message in the order written (blocks, counts, sizes, counters, \
         checksums last, so a checksum covers the fixed lengths). Each entry has `offset`, `width` and `endianness` of \
         the field and the `rule` as the specification writes it. Extra keys: `format: \"ascii_decimal\"` (the value is \
         written as ASCII digits of `width` bytes), `measures` (`offset` and `width` of the field a `next_field` size \
         measures). Rule `count`: the field holds `(length - record_offset) / record_width`. Rule `tlv`: from `offset` \
         to the end the message is a tree of blocks; replace each pair of markers by the length of the value between \
         them (form `fixed` or `short_long`), inner blocks first. `constructed` lists the block paths that hold \
         blocks. A message without its fixups is still in the language; the target is likely to reject it early.\n\
         - **Weights.** None. An alternative is repeated only to weigh the random value of an enumeration (about 1 in \
         10).\n\
         - **Delimited fields.** The token has the reference width of the field; the next field writes the delimiter.\n\
         - **Counters.** A counter fixup is the value the harness keeps per session.\n\
         - **Depth.** Nested blocks are unrolled by path, down to {depth} level(s).\n\
         - **Bodies.** A JSON body is one of at most {MAX_JSON_DOCUMENTS} documents built from its schema.\n",
        name = spec.protocol.name,
        depth = options.max_depth,
    )
}
