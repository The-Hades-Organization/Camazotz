//! Dissector em Lua para o Wireshark, gerado a partir da especificação.
//!
//! A saída é determinística: tipos e campos saem na ordem da especificação e o arquivo não leva data nem versão da
//! máquina. A lógica de enquadramento, casamento de tipo e árvore é o `runtime.lua`, igual em todo dissector; o que
//! muda de uma especificação para outra são as tabelas geradas aqui (campos, tipos, regras de enquadramento, portas).
//!
//! O enquadramento não faz parte da especificação (vem da análise da captura), por isso entra por `DissectorOptions`.

use std::collections::HashSet;
use std::fmt::Write as _;

use camazotz_spec::{DeviceRole, Direction, Endianness, Field, MessageType, SemanticClass, Spec, Transport};

use crate::dissector_lua::{ident, lua_bytes, lua_str};

/// Corpo do `runtime.lua`, acrescentado a todo dissector.
const RUNTIME: &str = include_str!("dissector/runtime.lua");

/// Onde começa o campo de tamanho em dígitos ASCII.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DissectorAnchor {
    /// Posição fixa, contada desde o início da mensagem.
    Fixed { offset: usize },
    /// Logo depois da `count`-ésima ocorrência de `byte` (a primeira é 1).
    AfterSeparator { byte: u8, count: usize },
    /// No primeiro token de exatamente `digits` dígitos que vem logo depois de `byte`.
    DigitToken { byte: u8 },
}

/// Como o campo de tamanho binário é codificado.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DissectorLength {
    /// Inteiro sem sinal de `width` bytes (1 a 8).
    Fixed { width: u8, endianness: Endianness },
    /// Inteiro de 7 bits por byte, o bit alto indica continuação.
    Varint,
}

/// Como o dissector acha o fim de cada mensagem num fluxo TCP (ou diz que cada datagrama é uma).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DissectorFraming {
    /// Cada datagrama UDP é uma mensagem.
    Datagram,
    /// Mensagens de `size` bytes.
    FixedSize { size: usize },
    /// Campo de tamanho em `offset`; `counts_whole` diz se o valor mede a mensagem inteira ou só o que vem depois dele.
    LengthPrefix {
        offset: usize,
        length: DissectorLength,
        counts_whole: bool,
    },
    /// Tamanho em dígitos ASCII decimais: fim do campo, mais o valor, mais `trailer` bytes.
    AsciiLength {
        anchor: DissectorAnchor,
        digits: usize,
        trailer: usize,
    },
    /// A mensagem termina em `bytes`, que fazem parte dela.
    Delimiter { bytes: Vec<u8> },
    /// Sem enquadramento conhecido: cada segmento recebido é tratado como uma mensagem.
    Unframed,
}

/// Escolhas do usuário e a análise da captura que a especificação não guarda.
#[derive(Debug, Clone, Default)]
pub struct DissectorOptions {
    /// Nome do protocolo (`--name`); sem ele vale o da especificação.
    pub name: Option<String>,
    /// Portas (`--port`); sem elas vale a da especificação.
    pub ports: Vec<u16>,
    /// Registra também um dissector heurístico (aceita só mensagem completa de tipo conhecido).
    pub heuristic: bool,
    /// Enquadramento das mensagens do cliente para o dispositivo.
    pub to_device: Option<DissectorFraming>,
    /// Enquadramento das mensagens do dispositivo para o cliente.
    pub from_device: Option<DissectorFraming>,
}

/// Por que o dissector não saiu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DissectorError {
    /// Nem a especificação nem as opções dão uma porta e a heurística não foi pedida.
    NoPort,
}

impl std::fmt::Display for DissectorError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoPort => formatter
                .write_str("the specification has no port; pass `--port <PORT>` or `--heuristic` to match by content"),
        }
    }
}

impl std::error::Error for DissectorError {}

/// Como um campo aparece na árvore.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Display {
    Uint { width: usize, hex: bool },
    Text,
    Bytes,
}

/// Gera o dissector Lua da especificação.
pub fn render_dissector(spec: &Spec, options: &DissectorOptions) -> Result<String, DissectorError> {
    let ports = if options.ports.is_empty() {
        spec.protocol.port.into_iter().collect()
    } else {
        sorted_unique(&options.ports)
    };
    if ports.is_empty() && !options.heuristic {
        return Err(DissectorError::NoPort);
    }
    let name = options.name.as_deref().unwrap_or(&spec.protocol.name);
    let filter = filter_name(name);
    let transport = match spec.protocol.transport {
        Transport::Tcp => "tcp",
        Transport::Udp => "udp",
    };
    let role = match spec.protocol.device_role {
        DeviceRole::Server => "server",
        DeviceRole::Client => "client",
    };

    let mut out = String::new();
    header(&mut out, spec, name, transport);
    let _ = writeln!(out, "local NAME = {}", lua_str(name));
    let _ = writeln!(out, "local TRANSPORT = {}", lua_str(transport));
    let _ = writeln!(out, "local DEVICE_ROLE = {}", lua_str(role));
    let port_list: Vec<String> = ports.iter().map(u16::to_string).collect();
    let _ = writeln!(out, "local PORTS = {{ {} }}", port_list.join(", "));
    out.push_str("local PORT_SET = {}\nfor _, port in ipairs(PORTS) do PORT_SET[port] = true end\n\n");
    let _ = writeln!(out, "local proto = Proto({}, {})", lua_str(&filter), lua_str(name));
    framings(&mut out, spec, options);
    let layout = fields_and_types(&mut out, spec, &filter);
    out.push_str(&layout);
    out.push('\n');
    out.push_str(RUNTIME);
    out.push('\n');
    registration(&mut out, options.heuristic, transport);
    Ok(out)
}

fn sorted_unique(ports: &[u16]) -> Vec<u16> {
    let mut sorted = ports.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    sorted
}

/// Nome de filtro do Wireshark: minúsculas, dígitos e `_`.
fn filter_name(name: &str) -> String {
    let id = ident(name);
    if id.is_empty() {
        "camazotz".to_owned()
    } else if id.starts_with(|c: char| c.is_ascii_digit()) {
        format!("p_{id}")
    } else {
        id
    }
}

fn header(out: &mut String, spec: &Spec, name: &str, transport: &str) {
    out.push_str("-- Generated by Camazotz (`camazotz emit dissector --format lua`). Do not edit by hand:\n");
    out.push_str("-- generate it again from the specification. Same specification and options, same file.\n");
    let _ = writeln!(
        out,
        "-- Protocol {} over {transport}: {} message type(s).\n--",
        lua_str(name),
        spec.messages.len()
    );
    out.push_str("-- Install: copy to the Wireshark plugin directory, or run `wireshark -X lua_script:<file>`.\n\n");
}

fn framing_lua(framing: &DissectorFraming) -> String {
    match framing {
        DissectorFraming::Datagram => r#"{ kind = "datagram" }"#.to_owned(),
        DissectorFraming::Unframed => r#"{ kind = "unframed" }"#.to_owned(),
        DissectorFraming::FixedSize { size } => format!(r#"{{ kind = "fixed_size", size = {size} }}"#),
        DissectorFraming::Delimiter { bytes } => {
            format!(r#"{{ kind = "delimiter", bytes = {} }}"#, lua_bytes(bytes))
        }
        DissectorFraming::LengthPrefix {
            offset,
            length,
            counts_whole,
        } => {
            let encoding = match length {
                DissectorLength::Varint => "varint = true".to_owned(),
                DissectorLength::Fixed { width, endianness } => {
                    format!("width = {width}, little = {}", *endianness == Endianness::Little)
                }
            };
            format!(r#"{{ kind = "length_prefix", offset = {offset}, {encoding}, whole = {counts_whole} }}"#)
        }
        DissectorFraming::AsciiLength {
            anchor,
            digits,
            trailer,
        } => {
            let anchor = match anchor {
                DissectorAnchor::Fixed { offset } => format!(r#"{{ kind = "fixed", offset = {offset} }}"#),
                DissectorAnchor::AfterSeparator { byte, count } => {
                    format!(r#"{{ kind = "after_separator", byte = {byte}, count = {count} }}"#)
                }
                DissectorAnchor::DigitToken { byte } => format!(r#"{{ kind = "digit_token", byte = {byte} }}"#),
            };
            format!(r#"{{ kind = "ascii_length", anchor = {anchor}, digits = {digits}, trailer = {trailer} }}"#)
        }
    }
}

/// Regras de enquadramento por sentido. Um sentido sem regra usa a do outro; sem nenhuma, UDP é datagrama e TCP
/// trata cada segmento como uma mensagem.
fn framings(out: &mut String, spec: &Spec, options: &DissectorOptions) {
    let fallback = match spec.protocol.transport {
        Transport::Udp => DissectorFraming::Datagram,
        Transport::Tcp => DissectorFraming::Unframed,
    };
    let to_device = options
        .to_device
        .clone()
        .or_else(|| options.from_device.clone())
        .unwrap_or_else(|| fallback.clone());
    let from_device = options.from_device.clone().unwrap_or_else(|| to_device.clone());
    let _ = writeln!(out, "local FRAMING_TO_DEVICE = {}", framing_lua(&to_device));
    if from_device == to_device {
        out.push_str("local FRAMING_FROM_DEVICE = FRAMING_TO_DEVICE\n\n");
    } else {
        let _ = writeln!(out, "local FRAMING_FROM_DEVICE = {}\n", framing_lua(&from_device));
    }
}

fn class_name(class: &SemanticClass) -> &'static str {
    match class {
        SemanticClass::Constant { .. } => "constant",
        SemanticClass::Variants { .. } => "variants",
        SemanticClass::Size => "size",
        SemanticClass::Counter => "counter",
        SemanticClass::Enumeration { .. } => "enumeration",
        SemanticClass::String { .. } => "string",
        SemanticClass::Echo => "echo",
        SemanticClass::Timestamp => "timestamp",
        SemanticClass::Volatile => "volatile",
        SemanticClass::Checksum => "checksum",
        SemanticClass::SessionId => "session_id",
        SemanticClass::Unknown => "unknown",
    }
}

fn uint_width(width: usize) -> Option<usize> {
    matches!(width, 1 | 2 | 3 | 4 | 8).then_some(width)
}

/// Um tipo de chave textual (sem opcode) mostra os campos fixos que nenhum detector explicou como texto.
fn is_textual(message: &MessageType) -> bool {
    message.opcode.is_none() && message.type_key.is_some()
}

fn display(message: &MessageType, field: &Field) -> Display {
    let numeric = |hex: bool| match (field.delimiter, uint_width(field.width)) {
        (None, Some(width)) => Display::Uint { width, hex },
        (Some(_), _) => Display::Text,
        (None, None) => Display::Bytes,
    };
    match &field.semantics {
        SemanticClass::String { .. }
        | SemanticClass::Timestamp
        | SemanticClass::Volatile
        | SemanticClass::Variants { .. } => Display::Text,
        SemanticClass::Constant { value } if value.iter().all(|byte| (0x20..0x7f).contains(byte)) => Display::Text,
        SemanticClass::Constant { .. } | SemanticClass::Size | SemanticClass::Counter => numeric(false),
        SemanticClass::Enumeration { .. } => numeric(false),
        SemanticClass::Checksum | SemanticClass::SessionId => numeric(true),
        SemanticClass::Echo | SemanticClass::Unknown => {
            if is_textual(message) || field.delimiter.is_some() {
                Display::Text
            } else {
                numeric(true)
            }
        }
    }
}

/// Tabelas de campos e tipos; devolve o texto para o chamador acrescentar depois das regras de enquadramento.
fn fields_and_types(out: &mut String, spec: &Spec, filter: &str) -> String {
    let mut abbreviations = HashSet::new();
    let mut unique = |wanted: String| {
        let mut candidate = wanted.clone();
        let mut n = 2;
        while !abbreviations.insert(candidate.clone()) {
            candidate = format!("{wanted}_{n}");
            n += 1;
        }
        candidate
    };

    out.push_str("local F = {}\n");
    let fixed = [
        ("type", "Message type", "string"),
        ("direction", "Direction", "string"),
        ("data", "Data", "bytes"),
    ];
    let mut slot = 0;
    for (id, label, kind) in fixed {
        slot += 1;
        let abbreviation = unique(format!("{filter}.{id}"));
        let _ = writeln!(
            out,
            "F[{slot}] = ProtoField.{kind}({}, {})",
            lua_str(&abbreviation),
            lua_str(label)
        );
    }
    out.push_str("local pf_type, pf_direction, pf_data = F[1], F[2], F[3]\n");

    let mut types = String::from("local TYPES = {\n");
    for message in &spec.messages {
        let type_ident = ident(&message.id);
        let body_field = spec
            .bodies
            .iter()
            .find(|body| body.message == message.id)
            .map(|body| body.field);
        let _ = writeln!(types, "    {{");
        let _ = writeln!(types, "        id = {},", lua_str(&message.id));
        let _ = writeln!(
            types,
            "        from_device = {},",
            message.direction == Direction::DeviceToClient
        );
        let _ = writeln!(types, "        variable = {},", message.has_variable_fields());
        match (&message.opcode, &message.type_key) {
            (Some(opcode), _) => {
                let mask = opcode.mask.map_or(String::new(), |mask| format!(", mask = {mask}"));
                let _ = writeln!(
                    types,
                    "        match = {{ kind = \"opcode\", offset = {}, width = {}, little = {}, value = {}{mask} }},",
                    opcode.offset,
                    opcode.width,
                    opcode.endianness == Endianness::Little,
                    opcode.value
                );
            }
            (None, Some(key)) => {
                let _ = writeln!(
                    types,
                    "        match = {{ kind = \"type_key\", index = {}, separator = {}, value = {} }},",
                    key.index,
                    key.separator,
                    lua_str(&key.value)
                );
            }
            (None, None) => {}
        }
        types.push_str("        fields = {\n");
        for (index, field) in message.fields.iter().enumerate() {
            let json = body_field == Some(index);
            let shown = if json { Display::Text } else { display(message, field) };
            let abbreviation = unique(format!("{filter}.{type_ident}.{}", ident(&field.name)));
            let class = class_name(&field.semantics);
            let label = if json {
                format!("{} [{class}, json]", field.name)
            } else {
                format!("{} [{class}]", field.name)
            };
            slot += 1;
            let declaration = match shown {
                Display::Uint { width, hex } => format!(
                    "ProtoField.uint{}({}, {}, {})",
                    width * 8,
                    lua_str(&abbreviation),
                    lua_str(&label),
                    if hex { "base.HEX" } else { "base.DEC" }
                ),
                Display::Text => format!("ProtoField.string({}, {})", lua_str(&abbreviation), lua_str(&label)),
                Display::Bytes => format!("ProtoField.bytes({}, {})", lua_str(&abbreviation), lua_str(&label)),
            };
            let _ = writeln!(out, "F[{slot}] = {declaration}");
            let kind = if json {
                "json"
            } else {
                match shown {
                    Display::Uint { .. } => "uint",
                    Display::Text => "string",
                    Display::Bytes => "bytes",
                }
            };
            let delimiter = field
                .delimiter
                .map_or(String::new(), |byte| format!(", delimiter = {byte}"));
            let _ = writeln!(
                types,
                "            {{ pf = F[{slot}], kind = \"{kind}\", little = {}, offset = {}, width = {}{delimiter} }},",
                field.endianness == Endianness::Little,
                field.offset,
                field.width
            );
        }
        types.push_str("        },\n    },\n");
    }
    types.push_str("}\n");
    out.push_str("proto.fields = F\n\n");
    types
}

fn registration(out: &mut String, heuristic: bool, transport: &str) {
    out.push_str("-- Registration.\n");
    let _ = writeln!(out, "local table_name = {}", lua_str(&format!("{transport}.port")));
    out.push_str("for _, port in ipairs(PORTS) do\n    DissectorTable.get(table_name):add(port, proto)\nend\n");
    if heuristic {
        let _ = writeln!(out, "proto:register_heuristic({}, heuristic)", lua_str(transport));
    }
}
