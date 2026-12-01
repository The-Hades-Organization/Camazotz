//! Saída nom (`emit nom`): um crate Rust que só lê as mensagens (um `struct` por tipo, `parse_<tipo>` em nom 8, o enum
//! `Message` do sentido principal e `parse_named` para os demais). O crate gerado depende só de `nom`.

use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;

use camazotz_spec::{
    ChecksumAlgorithm, ChecksumPosition, Direction, Field, FieldRule, LengthForm, SemanticClass, SizeSpan, Spec,
    Structure, StructureShape, TagForm, path_steps,
};

use crate::kaitai::body_doc;
use crate::layout::{
    Emitted, FieldStep, Kind, Layout, Step, classify, describe, hex_literal, is_big, layouts, snake, unique,
};
use crate::simulator::GeneratedFile;

/// Quantas mensagens gravadas vão para `tests/messages.txt`.
pub const NOM_MAX_RECORDED: usize = 200;

/// Uma mensagem da captura, com o tipo que a especificação lhe atribui.
#[derive(Debug, Clone)]
pub struct RecordedMessage {
    pub direction: Direction,
    /// `id` do tipo de mensagem na especificação.
    pub type_id: String,
    pub bytes: Vec<u8>,
}

/// Opções de `emit nom`.
#[derive(Debug, Clone, Default)]
pub struct NomOptions {
    /// Nome do crate; sem ele vem de `<protocolo>-parser`.
    pub name: Option<String>,
    /// Mensagens da captura; com elas o crate leva `tests/recorded.rs` e `tests/messages.txt`.
    pub recorded: Vec<RecordedMessage>,
}

/// Erros de `emit nom`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NomError {
    /// A especificação não tem tipo de mensagem.
    NoMessage,
    /// `--name` não serve de nome de crate.
    InvalidName(String),
    /// Uma mensagem gravada aponta para um tipo que a especificação não tem.
    UnknownType(String),
}

impl std::fmt::Display for NomError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoMessage => f.write_str("specification has no message type"),
            Self::InvalidName(name) => write!(
                f,
                "`{name}` is not a valid crate name: use letters, digits, `-` and `_`, starting with a letter"
            ),
            Self::UnknownType(id) => write!(f, "a recorded message has type `{id}`, which the specification lacks"),
        }
    }
}

impl std::error::Error for NomError {}

/// Nomes do crate gerado que um tipo de mensagem não pode tomar.
const RESERVED_TYPES: [&str; 6] = ["Message", "Block", "ParseErr", "Res", "Option", "Vec"];

/// Gera o crate Rust do parser.
pub fn generate_nom(spec: &Spec, options: &NomOptions) -> Result<Emitted, NomError> {
    let name = match &options.name {
        Some(name) => valid_crate_name(name)?,
        None => format!("{}-parser", snake(&spec.protocol.name).replace('_', "-")),
    };
    let all = layouts(spec);
    if all.is_empty() {
        return Err(NomError::NoMessage);
    }
    let idents: BTreeMap<&str, &Layout<'_>> = all.iter().map(|layout| (layout.message.id.as_str(), layout)).collect();
    let recorded = select_recorded(spec, &options.recorded, &idents)?;

    let mut generator = Generator {
        spec,
        code: String::new(),
        consts: String::new(),
        blocks: 0,
        rules_kept: 0,
        type_names: HashSet::new(),
    };
    let mut variants = Vec::new();
    for layout in &all {
        let type_name = generator.message(layout);
        variants.push((layout, type_name));
    }
    let top = if all
        .iter()
        .any(|layout| layout.message.direction == Direction::ClientToDevice)
    {
        Direction::ClientToDevice
    } else {
        Direction::DeviceToClient
    };
    let selected: Vec<&(&Layout<'_>, String)> = variants
        .iter()
        .filter(|(layout, _)| layout.message.direction == top)
        .collect();
    let dispatch = Dispatch::of(&selected);
    let mut lib = prelude(spec, &name, top);
    lib.push_str(&generator.consts);
    lib.push_str(&generator.code);
    lib.push_str(&message_enum(&selected, &dispatch, top));
    lib.push_str(&named(&variants));
    lib.push_str(&transitions(spec));

    let mut files = vec![
        GeneratedFile {
            path: "Cargo.toml".to_owned(),
            contents: cargo_toml(&name),
            write_once: false,
        },
        GeneratedFile {
            path: "src/lib.rs".to_owned(),
            contents: lib,
            write_once: false,
        },
    ];
    if !recorded.is_empty() {
        files.push(GeneratedFile {
            path: "tests/messages.txt".to_owned(),
            contents: messages_txt(&recorded),
            write_once: false,
        });
        files.push(GeneratedFile {
            path: "tests/recorded.rs".to_owned(),
            contents: recorded_test(&name, top),
            write_once: false,
        });
    }
    Ok(Emitted {
        files,
        rules_kept: generator.rules_kept,
        machines_kept: 0,
    })
}

fn valid_crate_name(name: &str) -> Result<String, NomError> {
    let first = name.chars().next().is_some_and(|c| c.is_ascii_alphabetic());
    if !first
        || name
            .chars()
            .any(|c| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_')))
    {
        return Err(NomError::InvalidName(name.to_owned()));
    }
    Ok(name.to_owned())
}

fn cargo_toml(name: &str) -> String {
    format!(
        "[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\npublish = false\n\n[dependencies]\nnom = \"8\"\n\n\
         # Fora de qualquer workspace do repositório que o contenha.\n[workspace]\n"
    )
}

// --- Mensagens gravadas ---

/// Até `NOM_MAX_RECORDED` mensagens, com ao menos uma de cada tipo e sentido, na ordem da captura, e o valor dos campos
/// sensíveis zerado.
fn select_recorded(
    spec: &Spec,
    recorded: &[RecordedMessage],
    idents: &BTreeMap<&str, &Layout<'_>>,
) -> Result<Vec<(Direction, String, Vec<u8>)>, NomError> {
    let mut chosen = vec![false; recorded.len()];
    let mut seen = HashSet::new();
    for (index, message) in recorded.iter().enumerate() {
        if !idents.contains_key(message.type_id.as_str()) {
            return Err(NomError::UnknownType(message.type_id.clone()));
        }
        if seen.insert((message.direction, message.type_id.as_str())) {
            chosen[index] = true;
        }
    }
    let mut room = NOM_MAX_RECORDED.saturating_sub(chosen.iter().filter(|c| **c).count());
    for flag in chosen.iter_mut().filter(|flag| !**flag) {
        if room == 0 {
            break;
        }
        *flag = true;
        room -= 1;
    }
    Ok(recorded
        .iter()
        .zip(chosen)
        .filter(|(_, keep)| *keep)
        .take(NOM_MAX_RECORDED)
        .filter_map(|(message, _)| {
            let layout = idents.get(message.type_id.as_str())?;
            let mut bytes = message.bytes.clone();
            let filler = masking_filler(layout);
            // Onde cada campo está nesta mensagem, medido antes de mascarar.
            let resolved = layout.message.resolved(&message.bytes);
            for mark in spec.sensitive.iter().filter(|mark| mark.message == message.type_id) {
                // Mensagem marcada que não se resolve não é gravada.
                let mut fields = layout.message.fields.iter().zip(&resolved.as_ref()?.fields);
                let Some((reference, field)) = fields.find(|(reference, _)| reference.name == mark.field) else {
                    continue;
                };
                // Depois de um campo de largura variável o deslocamento de referência não aponta o valor real:
                // mascarar ali apagaria outro campo ou deixaria o segredo, então a mensagem não é gravada.
                if variable_width_before(layout, reference.offset) {
                    return None;
                }
                // A extensão do campo inteiro marcado só se conhece com delimitador, `width_from` ou sem regra de
                // tamanho que o cubra; na dúvida, a mensagem não é gravada. A folha de uma estrutura se localiza
                // lendo a própria estrutura.
                if mark.path.is_none() && !reference.is_variable() && covered_by_size_rule(layout, reference) {
                    return None;
                }
                if mark.path.is_some() {
                    // Folha de uma estrutura: zera só o valor dela. Região que não se lê inteira não é gravada.
                    let structure = spec.structures.iter().find(|found| {
                        found.message == message.type_id
                            && layout
                                .message
                                .fields
                                .get(found.field)
                                .is_some_and(|held| held.name == mark.field)
                    })?;
                    let region = bytes.get_mut(field.offset..)?;
                    let leaf = mark.leaf_spans(structure, region).filter(|leaf| leaf.complete)?;
                    for span in leaf.values {
                        region[span].fill(filler);
                    }
                    continue;
                }
                let end = (field.offset + field.width).min(bytes.len());
                if field.offset < end {
                    bytes[field.offset..end].fill(filler);
                }
            }
            Some((message.direction, layout.ident.clone(), bytes))
        })
        .collect())
}

/// O zero que mascara viraria separador de uma chave ou de um campo delimitado por zero e deslocaria a leitura;
/// nesse caso o valor mascarado é preenchido com o dígito '0'.
fn masking_filler(layout: &Layout<'_>) -> u8 {
    let key_separator = layout.message.type_key.as_ref().map(|key| key.separator);
    let delimited = layout
        .fields()
        .iter()
        .any(|step| matches!(step.kind, Kind::Delimited(0)));
    if key_separator == Some(0) || delimited { b'0' } else { 0 }
}

/// Algum campo antes de `offset` muda de largura (delimitado ou medido por outro): o deslocamento de referência não
/// aponta o valor real.
fn variable_width_before(layout: &Layout<'_>, offset: usize) -> bool {
    layout
        .message
        .fields
        .iter()
        .any(|field| field.offset < offset && (field.delimiter.is_some() || measured_by_size_rule(layout, field)))
}

/// Alguma regra de tamanho mede um trecho que contém o campo, e `MessageType::resolved` não recalcula a largura dele.
fn covered_by_size_rule(layout: &Layout<'_>, field: &Field) -> bool {
    layout.message.fields.iter().any(|size| {
        let Some(FieldRule::Size(rule)) = size.rule else {
            return false;
        };
        match rule.span {
            SizeSpan::WholeMessage => field.offset != size.offset,
            SizeSpan::AfterField => field.offset >= size.offset + size.width,
            SizeSpan::NextField => field.offset == size.offset + size.width,
        }
    })
}

/// O campo logo depois de um campo de tamanho `next_field`. Vale a regra da especificação, não o
/// `FieldStep::measured_by` do layout, que ignora o campo cuja largura de referência o faz parecer um número.
fn measured_by_size_rule(layout: &Layout<'_>, field: &Field) -> bool {
    layout.message.fields.iter().any(|size| {
        size.offset + size.width == field.offset
            && matches!(size.rule, Some(FieldRule::Size(rule)) if rule.span == SizeSpan::NextField)
    })
}

fn direction_text(direction: Direction) -> &'static str {
    match direction {
        Direction::ClientToDevice => "client_to_device",
        Direction::DeviceToClient => "device_to_client",
    }
}

fn messages_txt(recorded: &[(Direction, String, Vec<u8>)]) -> String {
    let mut out = String::new();
    for (direction, type_id, bytes) in recorded {
        let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        let _ = writeln!(out, "{} {} {hex}", direction_text(*direction), type_id);
    }
    out
}

fn recorded_test(name: &str, top: Direction) -> String {
    let krate = name.replace('-', "_");
    format!(
        r#"//! Every recorded message parses, uses all its bytes and gets the type the specification assigns to it.
//! Masked fields are zeroed in `messages.txt`.

fn decode(hex: &str) -> Vec<u8> {{
    (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("hex digits"))
        .collect()
}}

#[test]
fn every_recorded_message_parses_to_its_type() {{
    let mut checked = 0;
    for line in include_str!("messages.txt").lines().filter(|line| !line.trim().is_empty()) {{
        let mut parts = line.split(' ');
        let (direction, type_id, hex) = (
            parts.next().expect("direction"),
            parts.next().expect("type"),
            parts.next().expect("hex"),
        );
        let bytes = decode(hex);
        if direction == "{top}" {{
            let message = {krate}::parse_message(&bytes).unwrap_or_else(|| panic!("{{type_id}}: {{hex}} does not parse"));
            assert_eq!(message.name(), type_id, "{{hex}}");
        }} else {{
            assert_eq!({krate}::parse_named(type_id, &bytes), Some(bytes.len()), "{{type_id}}: {{hex}}");
        }}
        checked += 1;
    }}
    assert!(checked > 0, "messages.txt is empty");
}}
"#,
        top = direction_text(top),
        krate = krate,
    )
}

// --- Prelúdio e funções de apoio do crate gerado ---

fn prelude(spec: &Spec, name: &str, top: Direction) -> String {
    format!(
        r#"//! Parser for the `{protocol}` protocol, generated by `camazotz emit nom` ({name}).
//!
//! It only reads messages. `parse_message` reads the {top} messages and returns the variant of `Message` that the
//! opcode or text key selects; `parse_named` reads a message of any type by name. The file is rewritten by the
//! generator: keep your own code in other files.

pub type ParseErr<'a> = nom::error::Error<&'a [u8]>;
pub type Res<'a, T> = nom::IResult<&'a [u8], T, ParseErr<'a>>;

/// Helpers the generated parsers share.
pub mod support {{
    use super::{{ParseErr, Res}};

    pub fn fail(input: &[u8]) -> nom::Err<ParseErr<'_>> {{
        nom::Err::Error(nom::error::Error::new(input, nom::error::ErrorKind::Verify))
    }}

    pub fn utf8<'a>(bytes: &'a [u8], at: &'a [u8]) -> Result<&'a str, nom::Err<ParseErr<'a>>> {{
        std::str::from_utf8(bytes).map_err(|_| fail(at))
    }}

    pub fn decimal(text: &str) -> Option<u64> {{
        if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {{
            return None;
        }}
        text.parse().ok()
    }}

    /// `value * scale + delta - consumed`: the length a size field gives.
    pub fn span(value: u64, scale: u64, delta: i64, consumed: usize, at: &[u8]) -> Result<usize, nom::Err<ParseErr<'_>>> {{
        let total = i128::from(value) * i128::from(scale) + i128::from(delta) - i128::try_from(consumed).unwrap_or(i128::MAX);
        usize::try_from(total).map_err(|_| fail(at))
    }}

    pub fn length(value: u64, at: &[u8]) -> Result<usize, nom::Err<ParseErr<'_>>> {{
        usize::try_from(value).map_err(|_| fail(at))
    }}

    pub fn read_uint(raw: &[u8], big: bool) -> u64 {{
        if big {{
            raw.iter().fold(0u64, |acc, byte| (acc << 8) | u64::from(*byte))
        }} else {{
            raw.iter().rev().fold(0u64, |acc, byte| (acc << 8) | u64::from(*byte))
        }}
    }}

    /// Length of a block: below 0x80 the byte itself, otherwise `0x80 + n` and n big endian bytes (n from 1 to 4).
    pub fn short_long(input: &[u8]) -> Res<'_, usize> {{
        let (rest, first) = nom::number::complete::u8::<_, ParseErr<'_>>(input)?;
        if first < 0x80 {{
            return Ok((rest, usize::from(first)));
        }}
        let extra = usize::from(first - 0x80);
        if !(1..=4).contains(&extra) {{
            return Err(fail(input));
        }}
        let (rest, raw) = nom::bytes::complete::take::<_, _, ParseErr<'_>>(extra)(rest)?;
        Ok((rest, usize::try_from(read_uint(raw, true)).map_err(|_| fail(input))?))
    }}

    /// The tag of a block in base 128: bytes up to the first one with the high bit off.
    pub fn base128_tag(input: &[u8]) -> Res<'_, &[u8]> {{
        let end = input.iter().position(|byte| *byte < 0x80).ok_or_else(|| fail(input))? + 1;
        nom::bytes::complete::take::<_, _, ParseErr<'_>>(end)(input)
    }}

    /// The opcode value of a message (after the mask), when the message reaches it.
    pub fn opcode(input: &[u8], offset: usize, width: usize, big: bool, mask: Option<u64>) -> Option<u64> {{
        let raw = input.get(offset..offset.checked_add(width)?)?;
        let value = read_uint(raw, big);
        Some(mask.map_or(value, |mask| value & mask))
    }}

    /// The token at `index` when the message is split by `separator`.
    pub fn token(input: &[u8], index: usize, separator: u8) -> Option<&[u8]> {{
        input.split(|byte| *byte == separator).nth(index)
    }}

    fn mask(value: u64, bits: u32) -> u64 {{
        if bits >= 64 {{ value }} else {{ value & ((1u64 << bits) - 1) }}
    }}

    fn plain_sum(data: &[u8]) -> u64 {{
        data.iter().fold(0u64, |acc, byte| acc.wrapping_add(u64::from(*byte)))
    }}

    pub fn sum(data: &[u8], bits: u32) -> u64 {{
        mask(plain_sum(data), bits)
    }}

    pub fn twos_complement_sum(data: &[u8], bits: u32) -> u64 {{
        mask(plain_sum(data).wrapping_neg(), bits)
    }}

    pub fn xor8(data: &[u8]) -> u64 {{
        u64::from(data.iter().fold(0u8, |acc, byte| acc ^ byte))
    }}

    pub fn crc(data: &[u8], width: u32, poly: u32, init: u32, reflect_in: bool, reflect_out: bool, xor_out: u32) -> u64 {{
        let mask = if width >= 32 {{ u32::MAX }} else {{ (1u32 << width) - 1 }};
        let top = 1u32 << (width - 1);
        let mut crc = init & mask;
        for byte in data {{
            let byte = if reflect_in {{ byte.reverse_bits() }} else {{ *byte }};
            crc ^= u32::from(byte) << (width - 8);
            for _ in 0..8 {{
                let shifted = crc << 1;
                crc = (if crc & top != 0 {{ shifted ^ poly }} else {{ shifted }}) & mask;
            }}
        }}
        if reflect_out {{
            crc = crc.reverse_bits() >> (32 - width);
        }}
        u64::from((crc ^ xor_out) & mask)
    }}

    /// Where the checksum field starts in a message of `len` bytes, when the message holds it after `start`.
    pub fn checksum_field(len: usize, width: usize, at_end: bool, fixed: usize, start: usize) -> Option<usize> {{
        let field = if at_end {{ len.checked_sub(width)? }} else {{ fixed }};
        (field >= start && field.checked_add(width)? <= len).then_some(field)
    }}

    /// Whether the `width` bytes at `start` hold `value` in the given byte order.
    pub fn field_equals(raw: &[u8], start: usize, width: usize, value: u64, big: bool) -> bool {{
        let Some(found) = raw.get(start..start + width) else {{
            return false;
        }};
        let mut expected: Vec<u8> = (0..width)
            .map(|index| u32::try_from(index * 8).ok().and_then(|shift| value.checked_shr(shift)).unwrap_or(0) as u8)
            .collect();
        if big {{
            expected.reverse();
        }}
        found == expected.as_slice()
    }}
}}

/// A block of a nested structure: tag, value and, for constructed blocks, the blocks inside the value.
#[derive(Debug, Clone, PartialEq)]
pub struct Block<'a> {{
    pub tag: &'a [u8],
    pub value: &'a [u8],
    pub children: Vec<Block<'a>>,
}}

"#,
        protocol = spec.protocol.name,
        top = direction_text(top),
    )
}

// --- Geração por tipo ---

struct Generator<'s> {
    spec: &'s Spec,
    /// `struct`, `impl` e `fn` dos tipos.
    code: String,
    /// `pub const` de enumerações e variantes, e os de cada estrutura TLV.
    consts: String,
    blocks: usize,
    rules_kept: usize,
    type_names: HashSet<String>,
}

/// Um campo do `struct` gerado.
struct Decl {
    name: String,
    ty: String,
    doc: Option<String>,
}

/// O que um trecho do layout vira: campos do `struct`, o corpo do `parse_` e o literal do `struct`.
struct Parsed {
    decls: Vec<Decl>,
    code: String,
}

struct Owner {
    /// Nome do `struct` (CamelCase).
    type_name: String,
    /// Identificador snake do tipo, que dá nome à função `parse_<ident>`.
    ident: String,
    doc: String,
}

fn camel(ident: &str) -> String {
    ident
        .split('_')
        .filter(|part| !part.is_empty())
        .map(|part| {
            let mut chars = part.chars();
            chars
                .next()
                .map(|first| first.to_ascii_uppercase().to_string() + chars.as_str())
                .unwrap_or_default()
        })
        .collect()
}

fn uint_type(width: usize) -> &'static str {
    match width {
        1 => "u8",
        2 => "u16",
        4 => "u32",
        _ => "u64",
    }
}

/// `b"\x01\x02"` com todos os bytes em hexadecimal.
fn byte_string(bytes: &[u8]) -> String {
    let mut out = String::from("b\"");
    for byte in bytes {
        let _ = write!(out, "\\x{byte:02x}");
    }
    out.push('"');
    out
}

fn byte_array(bytes: &[u8]) -> String {
    let items: Vec<String> = bytes.iter().map(|byte| format!("0x{byte:02x}")).collect();
    format!("&[{}]", items.join(", "))
}

fn doc_lines(out: &mut String, indent: &str, text: &str) {
    for line in text.lines() {
        let _ = writeln!(out, "{indent}/// {line}");
    }
}

impl Generator<'_> {
    /// Gera o `struct` e a função de um tipo de mensagem; devolve o nome do `struct`.
    fn message(&mut self, layout: &Layout<'_>) -> String {
        let mut type_name = camel(&layout.ident);
        if RESERVED_TYPES.contains(&type_name.as_str()) || self.type_names.contains(&type_name) {
            type_name.push_str("Type");
        }
        self.type_names.insert(type_name.clone());
        let mut used: HashSet<String> = layout.fields().iter().map(|field| field.name.clone()).collect();
        used.insert("raw".to_owned());
        let owner = Owner {
            type_name: type_name.clone(),
            ident: layout.ident.clone(),
            doc: format!(
                "Message type `{}` ({}).",
                layout.message.id,
                direction_text(layout.message.direction)
            ),
        };
        let parsed = self.steps(layout, &layout.steps, &owner, &mut used);
        self.finish(&owner, parsed);
        self.checksum(layout, &type_name);
        type_name
    }

    /// `struct` e `parse_<ident>` a partir dos passos.
    fn finish(&mut self, owner: &Owner, parsed: Parsed) {
        doc_lines(&mut self.code, "", &owner.doc);
        let _ = writeln!(
            self.code,
            "#[derive(Debug, Clone, PartialEq)]\npub struct {}<'a> {{",
            owner.type_name
        );
        let mut init = String::new();
        for decl in &parsed.decls {
            if let Some(doc) = &decl.doc {
                doc_lines(&mut self.code, "    ", doc);
            }
            let _ = writeln!(self.code, "    pub {}: {},", decl.name, decl.ty);
            let _ = write!(init, "{0}: v_{0}, ", decl.name);
        }
        let _ = writeln!(
            self.code,
            "    /// The bytes this value was read from.\n    pub raw: &'a [u8],\n}}\n"
        );
        let _ = write!(
            self.code,
            "pub fn parse_{ident}(input: &[u8]) -> Res<'_, {ty}<'_>> {{\n    let start = input;\n{body}    let raw = &start[..start.len() - input.len()];\n    Ok((input, {ty} {{ {init}raw }}))\n}}\n\n",
            ident = owner.ident,
            ty = owner.type_name,
            body = parsed.code,
        );
    }

    fn steps(&mut self, layout: &Layout<'_>, steps: &[Step<'_>], owner: &Owner, used: &mut HashSet<String>) -> Parsed {
        let mut parsed = Parsed {
            decls: Vec::new(),
            code: String::new(),
        };
        for step in steps {
            match step {
                Step::Lead(width) => {
                    let _ = writeln!(
                        parsed.code,
                        "    let (input, _) = nom::bytes::complete::take::<_, _, ParseErr<'_>>({width}usize)(input)?;"
                    );
                }
                Step::Field(field) => self.field(layout, field, &mut parsed),
                Step::Window(window) => {
                    let body_owner = Owner {
                        type_name: format!("{}Body", owner.type_name),
                        ident: format!("{}_body", owner.ident),
                        doc: format!("The bytes measured by `{}`.", window.size_name),
                    };
                    let inner = self.steps(layout, &window.steps, &body_owner, used);
                    self.finish(&body_owner, inner);
                    let consumed = if window.rule.span == SizeSpan::WholeMessage {
                        window.consumed
                    } else {
                        0
                    };
                    let name = unique("body".to_owned(), used);
                    let _ = writeln!(
                        parsed.code,
                        "    let (next, window) = nom::bytes::complete::take::<_, _, ParseErr<'_>>(support::span(u64::from(v_{size}), {scale}, {delta}, {consumed}, input)?)(input)?;\n    let (_, v_{name}) = parse_{ident}(window)?;\n    let input = next;",
                        size = window.size_name,
                        scale = window.rule.scale,
                        delta = window.rule.delta,
                        ident = body_owner.ident,
                    );
                    parsed.decls.push(Decl {
                        name,
                        ty: format!("{}<'a>", body_owner.type_name),
                        doc: Some(body_owner.doc.clone()),
                    });
                }
                Step::Structure(field, structure) => self.structure(layout, field, structure, owner, &mut parsed),
                Step::Body(field, body) => {
                    let _ = writeln!(
                        parsed.code,
                        "    let (input, v_{}) = nom::combinator::rest::<_, ParseErr<'_>>(input)?;",
                        field.name
                    );
                    parsed.decls.push(Decl {
                        name: field.name.clone(),
                        ty: "&'a [u8]".to_owned(),
                        doc: Some(format!("JSON body (not decoded). {}", body_doc(body))),
                    });
                }
                Step::Rest => {
                    let name = unique("rest".to_owned(), used);
                    let _ = writeln!(
                        parsed.code,
                        "    let (input, v_{name}) = nom::combinator::rest::<_, ParseErr<'_>>(input)?;"
                    );
                    parsed.decls.push(Decl {
                        name,
                        ty: "&'a [u8]".to_owned(),
                        doc: Some("The rest of the message.".to_owned()),
                    });
                }
            }
        }
        parsed
    }

    fn field(&mut self, layout: &Layout<'_>, step: &FieldStep<'_>, parsed: &mut Parsed) {
        let field = step.field;
        let measured = layout
            .fields()
            .iter()
            .any(|other| other.measured_by.is_some_and(|(index, _)| index == step.index));
        let windowed = matches!(field.rule, Some(FieldRule::Size(rule))
            if rule.span != SizeSpan::NextField
                && layout.steps.iter().any(|s| matches!(s, Step::Window(w) if w.size_field == step.index)));
        let checksum = matches!(field.rule, Some(FieldRule::Checksum(_))) && first_checksum(layout) == Some(step.index);
        if field.rule.is_some() && !(measured || windowed || checksum) {
            self.rules_kept += 1;
        }
        let width = match step.measured_by {
            Some((index, rule)) => {
                let size = layout.fields().into_iter().find(|candidate| candidate.index == index);
                match size {
                    Some(size) => format!(
                        "support::span(u64::from(v_{}), {}, {}, 0, input)?",
                        size.name, rule.scale, rule.delta
                    ),
                    None => format!("{}usize", step.width()),
                }
            }
            None => format!("{}usize", step.width()),
        };
        let name = &step.name;
        let mut doc = describe(self.spec, layout, step);
        let ty = match &step.kind {
            Kind::Constant(bytes) => {
                let _ = writeln!(
                    parsed.code,
                    "    let (input, _) = nom::bytes::complete::tag::<_, _, ParseErr<'_>>({}[..])(input)?;",
                    byte_array(bytes)
                );
                return;
            }
            Kind::Number => {
                let read = match step.width() {
                    1 => "nom::number::complete::u8".to_owned(),
                    width => format!(
                        "nom::number::complete::{}_u{}",
                        if is_big(step.endianness()) { "be" } else { "le" },
                        width * 8
                    ),
                };
                let _ = writeln!(
                    parsed.code,
                    "    let (input, v_{name}) = {read}::<_, ParseErr<'_>>(input)?;"
                );
                self.enumeration(layout, step);
                uint_type(step.width()).to_owned()
            }
            Kind::DecimalText | Kind::Text(_) => {
                if step.kind == Kind::DecimalText {
                    doc = Some(join(doc, "decimal digits in ASCII"));
                }
                let _ = writeln!(
                    parsed.code,
                    "    let (next, bytes) = nom::bytes::complete::take::<_, _, ParseErr<'_>>({width})(input)?;\n    let v_{name} = support::utf8(bytes, input)?;\n    let input = next;"
                );
                self.variants(layout, step);
                "&'a str".to_owned()
            }
            Kind::Delimited(byte) => {
                let _ = writeln!(
                    parsed.code,
                    "    let (next, bytes) = nom::bytes::complete::take_till::<_, _, ParseErr<'_>>(|byte: u8| byte == 0x{byte:02x})(input)?;\n    let v_{name} = support::utf8(bytes, input)?;\n    let input = next;"
                );
                self.variants(layout, step);
                "&'a str".to_owned()
            }
            Kind::Bytes => {
                let _ = writeln!(
                    parsed.code,
                    "    let (input, v_{name}) = nom::bytes::complete::take::<_, _, ParseErr<'_>>({width})(input)?;"
                );
                self.variants(layout, step);
                "&'a [u8]".to_owned()
            }
        };
        parsed.decls.push(Decl {
            name: name.clone(),
            ty,
            doc,
        });
    }

    /// Uma `pub const` por valor da enumeração; valores desconhecidos continuam legíveis (o campo é o inteiro).
    fn enumeration(&mut self, layout: &Layout<'_>, step: &FieldStep<'_>) {
        if step.sensitive.is_some() {
            return;
        }
        if let SemanticClass::Enumeration { values } = &step.field.semantics {
            for value in values {
                let _ = writeln!(
                    self.consts,
                    "pub const {}_{}_{}: {} = {};",
                    layout.ident.to_ascii_uppercase(),
                    step.name.to_ascii_uppercase(),
                    value,
                    uint_type(step.width()),
                    value
                );
            }
        }
    }

    fn variants(&mut self, layout: &Layout<'_>, step: &FieldStep<'_>) {
        if step.sensitive.is_some() {
            return;
        }
        if let SemanticClass::Variants { values } = &step.field.semantics {
            for (position, value) in values.iter().enumerate() {
                let _ = writeln!(
                    self.consts,
                    "/// {}\npub const {}_{}_VARIANT_{}: &[u8] = {};",
                    hex_literal(value),
                    layout.ident.to_ascii_uppercase(),
                    step.name.to_ascii_uppercase(),
                    position,
                    byte_array(value)
                );
            }
        }
    }

    fn structure(
        &mut self,
        layout: &Layout<'_>,
        field: &FieldStep<'_>,
        structure: &Structure,
        owner: &Owner,
        parsed: &mut Parsed,
    ) {
        match &structure.shape {
            StructureShape::Tlv {
                tag,
                length,
                max_depth,
                nodes,
            } => {
                let index = self.blocks;
                self.blocks += 1;
                let mut constructed: Vec<Vec<u8>> = Vec::new();
                if matches!(tag, TagForm::Fixed { .. }) {
                    for node in nodes.iter().filter(|node| node.constructed) {
                        let last = path_steps(&node.path).and_then(|steps| steps.last().copied());
                        let raw = last.and_then(|step| decode_hex(step.strip_suffix("[]").unwrap_or(step)));
                        if let Some(raw) = raw
                            && !constructed.contains(&raw)
                        {
                            constructed.push(raw);
                        }
                    }
                }
                self.blocks_fn(index, *tag, *length, *max_depth, &constructed);
                let _ = writeln!(
                    parsed.code,
                    "    let (input, region) = nom::combinator::rest::<_, ParseErr<'_>>(input)?;\n    let v_{} = parse_blocks_{index}(region)?;",
                    field.name
                );
                parsed.decls.push(Decl {
                    name: field.name.clone(),
                    ty: "Vec<Block<'a>>".to_owned(),
                    doc: Some(format!("Nested blocks, at most {max_depth} levels deep.")),
                });
            }
            StructureShape::Records { count_field, record } => {
                let record_type = format!("{}Record", owner.type_name);
                let record_ident = format!("{}_record", owner.ident);
                self.record(&record_type, &record_ident, record);
                let counted = count_field.and_then(|index| {
                    layout
                        .fields()
                        .into_iter()
                        .find(|candidate| candidate.index == index && candidate.kind == Kind::Number)
                });
                let combinator = match counted {
                    Some(count) => format!(
                        "nom::multi::count(parse_{record_ident}, support::length(u64::from(v_{}), input)?)",
                        count.name
                    ),
                    None => format!("nom::multi::many0(parse_{record_ident})"),
                };
                let _ = writeln!(
                    parsed.code,
                    "    let (input, v_{}) = nom::Parser::parse(&mut {combinator}, input)?;",
                    field.name
                );
                parsed.decls.push(Decl {
                    name: field.name.clone(),
                    ty: format!("Vec<{record_type}<'a>>"),
                    doc: Some("The list of records.".to_owned()),
                });
            }
        }
    }

    fn record(&mut self, type_name: &str, ident: &str, record: &[Field]) {
        let mut sorted: Vec<&Field> = record.iter().collect();
        sorted.sort_by_key(|field| field.offset);
        let mut used = HashSet::from(["raw".to_owned()]);
        let mut parsed = Parsed {
            decls: Vec::new(),
            code: String::new(),
        };
        let mut end = 0;
        for item in sorted {
            if item.offset != end {
                break;
            }
            end = item.offset + item.width;
            let name = unique(snake(&item.name), &mut used);
            match classify(item, false, None) {
                Kind::Constant(bytes) => {
                    let _ = writeln!(
                        parsed.code,
                        "    let (input, _) = nom::bytes::complete::tag::<_, _, ParseErr<'_>>({}[..])(input)?;",
                        byte_array(&bytes)
                    );
                }
                Kind::Number => {
                    let read = match item.width {
                        1 => "nom::number::complete::u8".to_owned(),
                        width => format!(
                            "nom::number::complete::{}_u{}",
                            if is_big(item.endianness) { "be" } else { "le" },
                            width * 8
                        ),
                    };
                    let _ = writeln!(
                        parsed.code,
                        "    let (input, v_{name}) = {read}::<_, ParseErr<'_>>(input)?;"
                    );
                    parsed.decls.push(Decl {
                        name,
                        ty: uint_type(item.width).to_owned(),
                        doc: None,
                    });
                }
                Kind::Text(_) => {
                    let _ = writeln!(
                        parsed.code,
                        "    let (next, bytes) = nom::bytes::complete::take::<_, _, ParseErr<'_>>({}usize)(input)?;\n    let v_{name} = support::utf8(bytes, input)?;\n    let input = next;",
                        item.width
                    );
                    parsed.decls.push(Decl {
                        name,
                        ty: "&'a str".to_owned(),
                        doc: None,
                    });
                }
                Kind::DecimalText | Kind::Delimited(_) | Kind::Bytes => {
                    let _ = writeln!(
                        parsed.code,
                        "    let (input, v_{name}) = nom::bytes::complete::take::<_, _, ParseErr<'_>>({}usize)(input)?;",
                        item.width
                    );
                    parsed.decls.push(Decl {
                        name,
                        ty: "&'a [u8]".to_owned(),
                        doc: None,
                    });
                }
            }
        }
        let owner = Owner {
            type_name: type_name.to_owned(),
            ident: ident.to_owned(),
            doc: "One record of the list.".to_owned(),
        };
        self.finish(&owner, parsed);
    }

    /// A função recursiva dos blocos de uma estrutura TLV, com o limite de descidas da especificação.
    fn blocks_fn(&mut self, index: usize, tag: TagForm, length: LengthForm, max_depth: usize, constructed: &[Vec<u8>]) {
        let items: Vec<String> = constructed.iter().map(|raw| byte_array(raw)).collect();
        let _ = writeln!(
            self.consts,
            "/// Tags of the blocks that hold other blocks (structure {index}).\npub const BLOCK_CONSTRUCTED_{index}: &[&[u8]] = &[{}];\n/// Deepest nesting the specification saw (structure {index}); a reader refuses to go further.\npub const BLOCK_MAX_DEPTH_{index}: usize = {max_depth};",
            items.join(", ")
        );
        let read_tag = match tag {
            TagForm::Fixed { width, .. } => {
                format!("nom::bytes::complete::take::<_, _, ParseErr<'_>>({width}usize)(input)?")
            }
            TagForm::Base128 => "support::base128_tag(input)?".to_owned(),
        };
        let read_length = match length {
            LengthForm::Fixed { width, endianness } => {
                let big = endianness.is_none_or(is_big);
                format!(
                    "{{\n            let (after, raw) = nom::bytes::complete::take::<_, _, ParseErr<'_>>({width}usize)(after_tag)?;\n            (after, support::length(support::read_uint(raw, {big}), after_tag)?)\n        }}"
                )
            }
            LengthForm::ShortLong => "support::short_long(after_tag)?".to_owned(),
        };
        let _ = write!(
            self.code,
            "/// Reads the blocks of a region (structure {index}).\npub fn parse_blocks_{index}(region: &[u8]) -> Result<Vec<Block<'_>>, nom::Err<ParseErr<'_>>> {{\n    blocks_{index}(region, 0)\n}}\n\nfn blocks_{index}(region: &[u8], descents: usize) -> Result<Vec<Block<'_>>, nom::Err<ParseErr<'_>>> {{\n    let mut input = region;\n    let mut blocks = Vec::new();\n    while !input.is_empty() {{\n        let (after_tag, tag) = {read_tag};\n        let (after_length, length) = {read_length};\n        let (after_value, value) = nom::bytes::complete::take::<_, _, ParseErr<'_>>(length)(after_length)?;\n        let children = if BLOCK_CONSTRUCTED_{index}.contains(&tag) {{\n            if descents >= BLOCK_MAX_DEPTH_{index} {{\n                return Err(support::fail(input));\n            }}\n            blocks_{index}(value, descents + 1)?\n        }} else {{\n            Vec::new()\n        }};\n        blocks.push(Block {{ tag, value, children }});\n        input = after_value;\n    }}\n    Ok(blocks)\n}}\n\n"
        );
    }

    /// `verify_checksum()` do primeiro campo de checksum do tipo.
    fn checksum(&mut self, layout: &Layout<'_>, type_name: &str) {
        let Some(step) = layout
            .fields()
            .into_iter()
            .find(|step| Some(step.index) == first_checksum(layout))
        else {
            return;
        };
        let Some(FieldRule::Checksum(rule)) = step.field.rule else {
            return;
        };
        let compute = match rule.algorithm {
            ChecksumAlgorithm::Sum { bits } => format!("support::sum(data, {bits})"),
            ChecksumAlgorithm::TwosComplementSum { bits } => format!("support::twos_complement_sum(data, {bits})"),
            ChecksumAlgorithm::Xor => "support::xor8(data)".to_owned(),
            ChecksumAlgorithm::Crc(params) => format!(
                "support::crc(data, {}, 0x{:x}, 0x{:x}, {}, {}, 0x{:x})",
                params.width, params.poly, params.init, params.reflect_in, params.reflect_out, params.xor_out
            ),
        };
        let _ = write!(
            self.code,
            "impl {type_name}<'_> {{\n    /// Whether the checksum field holds the value the specification computes over the message.\n    pub fn verify_checksum(&self) -> bool {{\n        let raw = self.raw;\n        let Some(at) = support::checksum_field(raw.len(), {width}, {at_end}, {fixed}, {start}) else {{\n            return false;\n        }};\n        let data = &raw[{start}..at];\n        support::field_equals(raw, at, {width}, {compute}, {big})\n    }}\n}}\n\n",
            width = step.width(),
            at_end = rule.position == ChecksumPosition::End,
            fixed = step.field.offset,
            start = rule.start,
            big = is_big(rule.endianness),
        );
    }
}

fn first_checksum(layout: &Layout<'_>) -> Option<usize> {
    layout
        .fields()
        .into_iter()
        .find(|step| matches!(step.field.rule, Some(FieldRule::Checksum(_))))
        .map(|step| step.index)
}

fn join(doc: Option<String>, extra: &str) -> String {
    match doc {
        Some(doc) => format!("{doc}; {extra}"),
        None => extra.to_owned(),
    }
}

// `is_multiple_of` exige Rust 1.90 e o MSRV do workspace é 1.88.
#[allow(clippy::manual_is_multiple_of)]
fn decode_hex(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 {
        return None;
    }
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok())
        .collect()
}

// --- Despacho, enum e funções por nome ---

/// Como `parse_message` escolhe o tipo: pelo opcode ou pelo token de texto.
enum Dispatch<'a> {
    Opcode {
        offset: usize,
        width: usize,
        big: bool,
        mask: Option<u64>,
        cases: Vec<(u64, &'a str)>,
    },
    Key {
        index: usize,
        separator: u8,
        cases: Vec<(&'a str, &'a str)>,
    },
    None,
}

impl<'a> Dispatch<'a> {
    fn of(selected: &[&'a (&Layout<'_>, String)]) -> Self {
        if let Some(first) = selected.iter().find_map(|(layout, _)| layout.message.opcode) {
            let mut cases: Vec<(u64, &str)> = Vec::new();
            for (layout, type_name) in selected {
                let Some(opcode) = layout.message.opcode else { continue };
                let same = (opcode.offset, opcode.width, opcode.endianness, opcode.mask)
                    == (first.offset, first.width, first.endianness, first.mask);
                if same && !cases.iter().any(|(value, _)| *value == opcode.value) {
                    cases.push((opcode.value, type_name.as_str()));
                }
            }
            return Self::Opcode {
                offset: first.offset,
                width: first.width,
                big: is_big(first.endianness),
                mask: first.mask,
                cases,
            };
        }
        let mut reference = None;
        let mut cases: Vec<(&str, &str)> = Vec::new();
        for (layout, type_name) in selected {
            let Some(key) = layout.message.type_key.as_ref() else {
                continue;
            };
            if *reference.get_or_insert((key.index, key.separator)) == (key.index, key.separator)
                && !cases.iter().any(|(value, _)| *value == key.value)
            {
                cases.push((key.value.as_str(), type_name.as_str()));
            }
        }
        match reference {
            Some((index, separator)) => Self::Key {
                index,
                separator,
                cases,
            },
            None => Self::None,
        }
    }

    fn in_switch(&self, type_name: &str) -> bool {
        match self {
            Self::Opcode { cases, .. } => cases.iter().any(|(_, name)| *name == type_name),
            Self::Key { cases, .. } => cases.iter().any(|(_, name)| *name == type_name),
            Self::None => false,
        }
    }
}

fn message_enum(selected: &[&(&Layout<'_>, String)], dispatch: &Dispatch<'_>, top: Direction) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "/// A {} message, by type.\n#[derive(Debug, Clone, PartialEq)]\npub enum Message<'a> {{",
        direction_text(top)
    );
    for (layout, type_name) in selected {
        let _ = writeln!(
            out,
            "    /// `{}`\n    {type_name}({type_name}<'a>),",
            layout.message.id
        );
    }
    out.push_str("}\n\nimpl Message<'_> {\n    /// The identifier of the message type.\n    pub fn name(&self) -> &'static str {\n        match self {\n");
    for (layout, type_name) in selected {
        let _ = writeln!(out, "            Self::{type_name}(_) => \"{}\",", layout.ident);
    }
    out.push_str("        }\n    }\n}\n\n");
    for (layout, type_name) in selected {
        let _ = write!(
            out,
            "fn try_{ident}(input: &[u8]) -> Option<Message<'_>> {{\n    match parse_{ident}(input) {{\n        Ok((rest, parsed)) if rest.is_empty() => Some(Message::{type_name}(parsed)),\n        _ => None,\n    }}\n}}\n\n",
            ident = layout.ident,
        );
    }
    let first = match dispatch {
        Dispatch::Opcode {
            offset,
            width,
            big,
            mask,
            cases,
        } => {
            let mask = mask.map_or("None".to_owned(), |mask| format!("Some(0x{mask:x})"));
            let mut text = format!(
                "match support::opcode(input, {offset}, {width}, {big}, {mask}) {{\n        Some(value) => match value {{\n"
            );
            for (value, type_name) in cases {
                let ident = ident_of(selected, type_name);
                let _ = writeln!(text, "            {value} => try_{ident}(input),");
            }
            text.push_str("            _ => None,\n        },\n        None => None,\n    }");
            text
        }
        Dispatch::Key {
            index,
            separator,
            cases,
        } => {
            let mut text = format!("match support::token(input, {index}, {separator}) {{\n");
            for (key, type_name) in cases {
                let ident = ident_of(selected, type_name);
                let _ = writeln!(
                    text,
                    "        Some({}) => try_{ident}(input),",
                    byte_string(key.as_bytes())
                );
            }
            text.push_str("        _ => None,\n    }");
            text
        }
        Dispatch::None => "None".to_owned(),
    };
    let mut chain = first;
    for (layout, type_name) in selected {
        if !dispatch.in_switch(type_name) {
            let _ = write!(chain, "\n        .or_else(|| try_{}(input))", layout.ident);
        }
    }
    let _ = write!(
        out,
        "/// Reads a {} message: the opcode or the text key picks the type; types with neither are tried in order\n/// after that. `None` when no type reads the whole message.\npub fn parse_message(input: &[u8]) -> Option<Message<'_>> {{\n    {chain}\n}}\n\n",
        direction_text(top)
    );
    out
}

fn ident_of<'a>(selected: &[&'a (&Layout<'_>, String)], type_name: &str) -> &'a str {
    selected
        .iter()
        .find(|(_, name)| name == type_name)
        .map_or("", |(layout, _)| layout.ident.as_str())
}

fn named(variants: &[(&Layout<'_>, String)]) -> String {
    let mut out = String::from(
        "/// Reads a message of the type `name` (the identifier of any type, of either direction). Returns how many bytes it\n/// used; `None` when the type is unknown or the bytes do not parse as it. The caller compares the count with the\n/// message length.\npub fn parse_named(name: &str, input: &[u8]) -> Option<usize> {\n    match name {\n",
    );
    for (layout, _) in variants {
        let _ = writeln!(
            out,
            "        \"{ident}\" => parse_{ident}(input).ok().map(|(rest, _)| input.len() - rest.len()),",
            ident = layout.ident
        );
    }
    out.push_str("        _ => None,\n    }\n}\n\n");
    out
}

fn transitions(spec: &Spec) -> String {
    let Some(machine) = &spec.states else {
        return String::new();
    };
    let mut out = format!(
        "/// State the conversation starts in.\npub const INITIAL_STATE: &str = {:?};\n\n/// Conversation state machine, documentation only: (from, message type, to).\npub const TRANSITIONS: &[(&str, &str, &str)] = &[\n",
        machine.initial
    );
    for transition in &machine.transitions {
        let _ = writeln!(
            out,
            "    ({:?}, {:?}, {:?}),",
            transition.from, transition.message_type, transition.to
        );
    }
    out.push_str("];\n");
    out
}
