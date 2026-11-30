//! Relatório em Markdown gerado da especificação. A saída é determinística: a mesma entrada produz o mesmo texto,
//! sem hora, sem aleatoriedade e sem iterar mapas de ordem indefinida.

use std::fmt::Write as _;
use std::ops::Range;

use camazotz_spec::{
    BoundaryProposer, Direction, DisputedBoundary, Endianness, FallbackReason, FidelityLevel, Field, JsonClass,
    JsonField, LengthForm, MessageRole, MessageType, NodeClass, Opcode, SegmentationMethod, SelectorSource,
    SemanticClass, SensitiveKind, Spec, StringEncoding, StructureNode, StructureShape, TagForm, Transport, path_steps,
    read_leaf,
};

/// Campo com confiança abaixo deste valor entra nos avisos.
pub const LOW_CONFIDENCE_THRESHOLD: f64 = 0.7;
/// Quantos exemplos em hex cada tipo de mensagem mostra.
pub const MAX_EXAMPLES: usize = 3;
/// Concordância abaixo disto entra nos avisos (spec de segmentação).
pub const LOW_AGREEMENT_THRESHOLD: f64 = 0.5;
/// Bytes mostrados de cada lado de uma fronteira em disputa.
const BOUNDARY_CONTEXT_BYTES: usize = 4;
/// Acima disto o exemplo é cortado, para uma mensagem grande não dominar a seção.
const MAX_EXAMPLE_BYTES: usize = 48;

/// Trecho de uma mensagem da captura com entropia alta (provável cifra ou compressão).
#[derive(Debug, Clone, PartialEq)]
pub struct EntropyFlag {
    /// Índice da mensagem na captura, o mesmo que a evidência dos campos usa.
    pub message: usize,
    /// Bytes do trecho, relativos ao início da mensagem.
    pub range: Range<usize>,
    pub bits_per_byte: f64,
}

/// O que o relatório precisa além da especificação: ela guarda só índices de evidência, então os bytes das mensagens
/// e os avisos da inferência chegam por aqui.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ReportContext {
    /// Bytes das mensagens da captura; a posição no vetor é o índice citado na evidência.
    pub messages: Vec<Vec<u8>>,
    /// Descrição do enquadramento detectado (por exemplo `length prefix, 2 bytes, big-endian`), quando conhecida.
    pub framing: Option<String>,
    pub entropy_flags: Vec<EntropyFlag>,
    /// Índices das mensagens da captura que nenhum tipo explica.
    pub unexplained: Vec<usize>,
}

/// Gera o relatório da especificação. Não valida: quem lê a especificação já validou.
pub fn render_report(spec: &Spec, context: &ReportContext) -> String {
    let mut out = String::new();
    write_title(&mut out, spec);
    write_overview(&mut out, spec, context);
    write_fidelity(&mut out, spec);
    write_states(&mut out, spec);
    for message in &spec.messages {
        write_message(&mut out, spec, message, context);
    }
    write_warnings(&mut out, spec, context);
    out
}

fn write_title(out: &mut String, spec: &Spec) {
    let _ = writeln!(out, "# Protocol report: {}\n", code(&spec.protocol.name));
}

fn write_overview(out: &mut String, spec: &Spec, context: &ReportContext) {
    let protocol = &spec.protocol;
    let requests = spec.messages.iter().filter(|m| m.role == MessageRole::Request).count();
    let responses = spec.messages.len() - requests;
    let port = protocol.port.map_or_else(|| "unknown".to_string(), |p| p.to_string());
    let framing = context.framing.as_deref().unwrap_or("not recorded");

    out.push_str("## Overview\n\n| | |\n|---|---|\n");
    let _ = writeln!(out, "| Transport | {} |", transport_name(protocol.transport));
    let _ = writeln!(out, "| Port | {port} |");
    let _ = writeln!(out, "| Framing | {} |", cell(framing));
    let _ = writeln!(out, "| Device role | {} |", device_role_text(protocol.device_role));
    if let Some(decryption) = &protocol.decryption {
        let _ = writeln!(out, "| Decryption | {} |", decryption_text(decryption));
    }
    let _ = writeln!(
        out,
        "| Message types | {} ({requests} requests, {responses} responses) |\n",
        spec.messages.len()
    );
}

/// `TLS 1.3`, `TLS 1.2, 1.3` ou `plugin xor-autokey`; nunca caminho nem chave.
fn decryption_text(decryption: &camazotz_spec::Decryption) -> String {
    match decryption.method {
        camazotz_spec::DecryptionMethod::Tls => format!("TLS {}", decryption.versions.join(", ")),
        camazotz_spec::DecryptionMethod::Plugin => {
            format!("plugin {}", decryption.name.as_deref().unwrap_or("unnamed"))
        }
    }
}

fn device_role_text(role: camazotz_spec::DeviceRole) -> &'static str {
    match role {
        camazotz_spec::DeviceRole::Server => "server (the client connects to the device)",
        camazotz_spec::DeviceRole::Client => "client (the device dials out)",
    }
}

fn write_fidelity(out: &mut String, spec: &Spec) {
    out.push_str("## Expected fidelity\n\n");
    let tagged: Vec<(&MessageType, camazotz_spec::ResponseFidelity)> = spec
        .messages
        .iter()
        .filter_map(|m| m.fidelity.map(|f| (m, f)))
        .collect();
    let Some(floor) = tagged.iter().map(|(_, f)| f.level).min() else {
        out.push_str("No response carries a fidelity record yet, so no level is claimed.\n\n");
        return;
    };
    let _ = writeln!(
        out,
        "The simulator is expected to answer at **{}** or above for every response; the weakest response sets the \
         floor ([levels](fidelity.md)).\n",
        level_name(floor)
    );
    out.push_str("| Response | Level | Fallback reason |\n|---|---|---|\n");
    for (message, fidelity) in tagged {
        let reason = fidelity.fallback_reason.map_or("-", fallback_text);
        let _ = writeln!(
            out,
            "| {} | {} | {reason} |",
            code(&message.id),
            level_name(fidelity.level)
        );
    }
    out.push('\n');
}

fn write_states(out: &mut String, spec: &Spec) {
    let Some(machine) = &spec.states else {
        return;
    };
    out.push_str("## Conversation states\n\n");
    let _ = writeln!(
        out,
        "{} states and {} transitions from {} session(s), k = {}, confidence {:.2}. The initial state is {}.\n",
        machine.states.len(),
        machine.transitions.len(),
        machine.sessions,
        machine.k,
        machine.confidence.get(),
        code(&machine.initial)
    );
    for note in &machine.notes {
        let _ = writeln!(out, "- {note}");
    }
    if !machine.notes.is_empty() {
        out.push('\n');
    }
    out.push_str("```mermaid\n");
    out.push_str(&crate::diagram::mermaid(machine));
    out.push_str("```\n\n");
}

fn write_message(out: &mut String, spec: &Spec, message: &MessageType, context: &ReportContext) {
    let _ = writeln!(out, "## Message type {}\n", code(&message.id));
    let _ = writeln!(out, "- Direction: {}", direction_text(message.direction));
    let _ = writeln!(out, "- Role: {}", role_text(message.role));
    let _ = writeln!(
        out,
        "- Opcode: {}",
        message.opcode.as_ref().map_or_else(|| "none".to_string(), opcode_text)
    );
    write_pairing(out, spec, message);
    if let Some(fidelity) = message.fidelity {
        let _ = writeln!(out, "- Fidelity: {}", level_name(fidelity.level));
    }
    out.push('\n');
    write_field_table(out, message, spec);
    write_json_body(out, spec, message);
    write_structures(out, spec, message, context);
    write_selectors(out, spec, message);
    write_segmentation(out, spec, message, context);
    if has_sensitive_field(spec, message) {
        out.push_str("Examples are withheld: this type has fields marked sensitive.\n\n");
    } else {
        write_examples(out, message, context);
    }
}

fn write_pairing(out: &mut String, spec: &Spec, message: &MessageType) {
    match message.role {
        MessageRole::Response => {
            let targets: Vec<String> = message.request_ids().map(code).collect();
            let target = if targets.is_empty() {
                "unknown".to_string()
            } else {
                targets.join(", ")
            };
            let _ = writeln!(out, "- Responds to: {target}");
        }
        MessageRole::Request => {
            let answers: Vec<String> = spec
                .messages
                .iter()
                .filter(|m| m.answers(&message.id))
                .map(|m| code(&m.id))
                .collect();
            let text = if answers.is_empty() {
                "none".to_string()
            } else {
                answers.join(", ")
            };
            let _ = writeln!(out, "- Answered by: {text}");
        }
    }
}

/// A classe da marca que cobre o campo todo.
fn is_sensitive(spec: &Spec, message: &MessageType, field: &Field) -> Option<SensitiveKind> {
    spec.sensitive
        .iter()
        .find(|mark| mark.message == message.id && mark.field == field.name && mark.path.is_none())
        .map(|mark| mark.kind)
}

/// A classe da marca de uma folha da estrutura do campo; sem `path`, a de qualquer folha dele.
fn sensitive_leaf(spec: &Spec, message: &MessageType, field: &Field, path: Option<&str>) -> Option<SensitiveKind> {
    spec.sensitive
        .iter()
        .find(|mark| {
            mark.message == message.id
                && mark.field == field.name
                && mark
                    .path
                    .as_deref()
                    .is_some_and(|marked| path.is_none_or(|wanted| marked == wanted))
        })
        .map(|mark| mark.kind)
}

fn has_sensitive_field(spec: &Spec, message: &MessageType) -> bool {
    message.fields.iter().any(|field| {
        is_sensitive(spec, message, field).is_some() || sensitive_leaf(spec, message, field, None).is_some()
    })
}

fn write_field_table(out: &mut String, message: &MessageType, spec: &Spec) {
    let fields = &message.fields;
    if fields.is_empty() {
        out.push_str("No fields were inferred for this type.\n\n");
        return;
    }
    out.push_str("| Field | Offset | Width | Endianness | Class | Confidence |\n|---|---|---|---|---|---|\n");
    for field in fields {
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {} | {:.2} |",
            code(&field.name),
            field.offset,
            field.width,
            endianness_text(field.endianness),
            cell(&match is_sensitive(spec, message, field).or_else(|| {
                // A constante do campo da estrutura traz os bytes da folha sensível junto.
                let holds_bytes = matches!(
                    field.semantics,
                    SemanticClass::Constant { .. } | SemanticClass::Variants { .. }
                );
                sensitive_leaf(spec, message, field, None).filter(|_| holds_bytes)
            }) {
                Some(kind) => format!("masked ({})", kind.as_str()),
                None => class_text(&field.semantics),
            }),
            field.confidence.get()
        );
    }
    out.push('\n');
}

/// O esquema do corpo JSON do tipo, um caminho por linha; sem corpo JSON, nada.
fn write_json_body(out: &mut String, spec: &Spec, message: &MessageType) {
    let Some(body) = spec.bodies.iter().find(|body| body.message == message.id) else {
        return;
    };
    let field_name = message.fields.get(body.field).map_or("?", |field| field.name.as_str());
    let _ = writeln!(out, "### JSON body in field {}\n", code(field_name));
    out.push_str("| Path | Type | Required | Range | Class | Confidence |\n|---|---|---|---|---|---|\n");
    for field in body.schema.json_fields() {
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {} | {:.2} |",
            code(&field.path),
            field.json_type.as_str(),
            if field.optional { "no" } else { "yes" },
            cell(&json_range_text(field)),
            cell(&json_class_text(&field.semantics)),
            field.confidence.get()
        );
    }
    out.push('\n');
}

/// As estruturas aninhadas do tipo: a árvore de blocos indentada por nível (caminho, classe, faixa de comprimento,
/// exemplo) ou o formato do registro de uma tabela. O exemplo é mascarado quando o campo da estrutura é sensível.
fn write_structures(out: &mut String, spec: &Spec, message: &MessageType, context: &ReportContext) {
    for structure in spec
        .structures
        .iter()
        .filter(|structure| structure.message == message.id)
    {
        let Some(field) = message.fields.get(structure.field) else {
            continue;
        };
        match &structure.shape {
            StructureShape::Tlv { tag, length, nodes, .. } => {
                let _ = writeln!(out, "### Nested blocks in field {}\n", code(&field.name));
                let whole = is_sensitive(spec, message, field);
                out.push_str("```text\n");
                for node in nodes {
                    let depth = path_steps(&node.path).map_or(1, |steps| steps.len());
                    let masked = whole.or_else(|| sensitive_leaf(spec, message, field, Some(&node.path)));
                    let class = if node.constructed {
                        "block".to_string()
                    } else {
                        match &node.class {
                            None => "unknown".to_string(),
                            Some(NodeClass::Constant { .. }) if masked.is_some() => "constant".to_string(),
                            Some(NodeClass::Enumeration { .. }) if masked.is_some() => "enumeration".to_string(),
                            Some(class) => node_class_text(class),
                        }
                    };
                    let range = node
                        .length_range
                        .map_or_else(String::new, |range| format!(", length {} to {}", range.min, range.max));
                    let example = match (node.constructed, masked) {
                        (true, _) => String::new(),
                        (false, Some(kind)) => format!(", example masked ({})", sensitive_text(kind)),
                        (false, None) => node_example(node, field.offset, *tag, *length, context)
                            .map_or_else(String::new, |example| format!(", example {example}")),
                    };
                    let _ = writeln!(out, "{}{}: {class}{range}{example}", "  ".repeat(depth - 1), node.path);
                }
                out.push_str("```\n\n");
            }
            StructureShape::Records { count_field, record } => {
                let _ = writeln!(out, "### Records in field {}\n", code(&field.name));
                if let Some(count) = count_field.and_then(|count| message.fields.get(count)) {
                    let _ = writeln!(out, "Counted by field {}.\n", code(&count.name));
                }
                out.push_str("| Field | Offset | Width | Class | Confidence |\n|---|---|---|---|---|\n");
                for item in record {
                    let _ = writeln!(
                        out,
                        "| {} | {} | {} | {} | {:.2} |",
                        code(&item.name),
                        item.offset,
                        item.width,
                        cell(&class_text(&item.semantics)),
                        item.confidence.get()
                    );
                }
                out.push('\n');
            }
        }
    }
}

fn sensitive_text(kind: SensitiveKind) -> String {
    format!("{kind:?}").to_lowercase()
}

fn node_class_text(class: &NodeClass) -> String {
    match class {
        NodeClass::Constant { value } => format!("constant {}", hex_plain(value)),
        NodeClass::Enumeration { values } => {
            let list: Vec<String> = values.iter().map(|value| hex_plain(value)).collect();
            format!("enumeration {{{}}}", list.join(", "))
        }
        NodeClass::Counter => "counter".to_string(),
        NodeClass::Echo {
            request_path: Some(path),
            ..
        } => format!("echo of {path}"),
        NodeClass::Echo {
            request_field: Some(index),
            ..
        } => format!("echo of field {index}"),
        NodeClass::Echo { .. } => "echo".to_string(),
        NodeClass::Identifier { .. } => "identifier (base 128)".to_string(),
        NodeClass::String { encoding } => match encoding {
            StringEncoding::Ascii => "string (ascii)".to_string(),
            StringEncoding::Utf8 => "string (utf8)".to_string(),
        },
        NodeClass::Volatile => "volatile".to_string(),
        NodeClass::Unknown => "unknown".to_string(),
    }
}

fn hex_plain(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// O valor de uma folha na primeira mensagem que a evidência do nó cita: hexadecimal, ou números separados por ponto
/// quando o nó é um identificador em base 128.
fn node_example(
    node: &StructureNode,
    offset: usize,
    tag: TagForm,
    length: LengthForm,
    context: &ReportContext,
) -> Option<String> {
    let bytes = node
        .evidence
        .iter()
        .find_map(|index| context.messages.get(*index))
        .map(|message| message.as_slice())?;
    let value = read_leaf(tag, length, bytes.get(offset..)?, &node.path)?;
    if matches!(node.class, Some(NodeClass::Identifier { .. })) {
        return Some(dotted_identifier(&value));
    }
    Some(hex_preview(&value))
}

/// Os grupos de 7 bits de um identificador em base 128, como números separados por ponto; o primeiro byte do tipo
/// OID carrega dois números.
fn dotted_identifier(value: &[u8]) -> String {
    let mut numbers: Vec<u64> = Vec::new();
    let mut current = 0u64;
    for byte in value {
        current = (current << 7) | u64::from(byte & 0x7f);
        if byte & 0x80 == 0 {
            numbers.push(current);
            current = 0;
        }
    }
    if let Some(first) = numbers.first().copied() {
        let (head, tail) = if first < 40 {
            (0, first)
        } else if first < 80 {
            (1, first - 40)
        } else {
            (2, first - 80)
        };
        numbers.splice(0..1, [head, tail]);
    }
    numbers.iter().map(u64::to_string).collect::<Vec<_>>().join(".")
}

/// Os campos cujo valor decide a resposta do tipo; some quando a spec não tem seletores para ele.
fn write_selectors(out: &mut String, spec: &Spec, message: &MessageType) {
    let Some(entry) = spec.selectors.iter().find(|entry| entry.message == message.id) else {
        return;
    };
    out.push_str("### Selectors\n\n");
    out.push_str("| Source | Echoed | Distinct values | Coverage | Confidence |\n|---|---|---|---|---|\n");
    for selector in &entry.selectors {
        let source = match &selector.source {
            SelectorSource::Field { field } => {
                format!(
                    "field {}",
                    message.fields.get(*field).map_or("?", |field| field.name.as_str())
                )
            }
            SelectorSource::JsonPath { path } => format!("JSON path {path}"),
        };
        let _ = writeln!(
            out,
            "| {} | {} | {} | {:.2} | {:.2} |",
            cell(&source),
            if selector.echoed { "yes" } else { "no" },
            selector.distinct_values,
            selector.coverage,
            selector.confidence.get()
        );
    }
    out.push('\n');
}

fn json_range_text(field: &JsonField) -> String {
    match (field.range, field.length) {
        (Some(range), _) => format!("{} to {}", range.min, range.max),
        (None, Some(length)) => format!("length {} to {}", length.min, length.max),
        (None, None) => "-".to_string(),
    }
}

fn json_class_text(class: &JsonClass) -> String {
    match class {
        JsonClass::Constant { value } => format!("constant `{value}`"),
        JsonClass::Enumeration { values } => {
            let list: Vec<String> = values.iter().map(|value| format!("`{value}`")).collect();
            format!("enumeration {{{}}}", list.join(", "))
        }
        JsonClass::Counter { step: Some(step) } => format!("counter (step {step})"),
        JsonClass::Counter { step: None } => "counter".to_string(),
        JsonClass::Timestamp { format } => format!("timestamp ({})", format.as_str()),
        JsonClass::TimestampOffset {
            format,
            offset_from,
            seconds,
        } => format!("timestamp ({}), {seconds:+} s from `{offset_from}`", format.as_str()),
        JsonClass::Volatile => "volatile".to_string(),
        JsonClass::Echo { request_path } => format!("echo of {}", code(request_path)),
        JsonClass::ListLength { of } => format!("length of {}", code(of)),
        JsonClass::Unknown => "unknown".to_string(),
    }
}

/// Subseção `### Segmentation`: método, concordância e uma linha por fronteira em disputa, com os bytes ao redor na
/// primeira mensagem de exemplo (omitidos quando o tipo tem campo sensível, como os exemplos).
fn write_segmentation(out: &mut String, spec: &Spec, message: &MessageType, context: &ReportContext) {
    let Some(segmentation) = &message.segmentation else {
        return;
    };
    let method = match segmentation.method {
        SegmentationMethod::Consensus => "consensus",
        SegmentationMethod::Delta => "delta",
    };
    out.push_str("### Segmentation\n\n");
    let _ = writeln!(
        out,
        "Method: {method}. Agreement: {:.0}% of the proposed boundaries.\n",
        segmentation.agreement * 100.0
    );
    out.push_str("| Offset | Proposed by | Support | Bytes around |\n|---|---|---|---|\n");
    let sample = if has_sensitive_field(spec, message) {
        None
    } else {
        example_indexes(message, context)
            .first()
            .map(|index| context.messages[*index].as_slice())
    };
    for boundary in &segmentation.disputed {
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} |",
            boundary.offset,
            proposer_text(boundary),
            boundary
                .support
                .map_or_else(|| "-".to_string(), |share| format!("{:.0}%", share * 100.0)),
            sample.map_or_else(
                || "-".to_string(),
                |bytes| cell(&boundary_bytes(bytes, boundary.offset))
            ),
        );
    }
    out.push('\n');
}

fn proposer_text(boundary: &DisputedBoundary) -> &'static str {
    match boundary.proposed_by {
        BoundaryProposer::Alignment => "alignment",
        BoundaryProposer::Delta => "delta",
    }
}

/// Bytes antes e depois da fronteira, no formato `... 3f 00 | 1a 2b ...`.
fn boundary_bytes(bytes: &[u8], offset: usize) -> String {
    let offset = offset.min(bytes.len());
    let from = offset.saturating_sub(BOUNDARY_CONTEXT_BYTES);
    let to = (offset + BOUNDARY_CONTEXT_BYTES).min(bytes.len());
    let hex = |slice: &[u8]| slice.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ");
    let lead = if from > 0 { "... " } else { "" };
    let trail = if to < bytes.len() { " ..." } else { "" };
    format!(
        "{lead}{} | {}{trail}",
        hex(&bytes[from..offset]),
        hex(&bytes[offset..to])
    )
}

fn write_examples(out: &mut String, message: &MessageType, context: &ReportContext) {
    let indexes = example_indexes(message, context);
    if indexes.is_empty() {
        out.push_str("No example available: the evidence does not point to a recorded message.\n\n");
        return;
    }
    out.push_str("Examples from the evidence:\n\n```text\n");
    for index in indexes {
        let _ = writeln!(out, "#{index}: {}", hex_preview(&context.messages[index]));
    }
    out.push_str("```\n\n");
}

/// Índices distintos citados pela evidência dos campos, em ordem crescente, que existem na captura fornecida.
fn example_indexes(message: &MessageType, context: &ReportContext) -> Vec<usize> {
    let mut indexes: Vec<usize> = message
        .fields
        .iter()
        .flat_map(|field| field.evidence.iter().copied())
        .filter(|index| *index < context.messages.len())
        .collect();
    indexes.sort_unstable();
    indexes.dedup();
    indexes.truncate(MAX_EXAMPLES);
    indexes
}

fn write_warnings(out: &mut String, spec: &Spec, context: &ReportContext) {
    out.push_str("## Warnings\n\n");
    let mut any = false;

    for flag in sorted_flags(&context.entropy_flags) {
        any = true;
        let _ = writeln!(
            out,
            "- High entropy: message #{} bytes {}..{} ({:.2} bits per byte), likely encrypted or compressed.",
            flag.message, flag.range.start, flag.range.end, flag.bits_per_byte
        );
    }
    for message in &spec.messages {
        for field in message
            .fields
            .iter()
            .filter(|f| f.confidence.get() < LOW_CONFIDENCE_THRESHOLD)
        {
            any = true;
            let _ = writeln!(
                out,
                "- Low confidence: {} has confidence {:.2} (below {LOW_CONFIDENCE_THRESHOLD:.2}).",
                code(&format!("{}.{}", message.id, field.name)),
                field.confidence.get()
            );
        }
    }
    for message in &spec.messages {
        let unknown = message
            .fields
            .iter()
            .filter(|f| f.semantics == SemanticClass::Unknown)
            .count();
        if unknown > 0 {
            any = true;
            let _ = writeln!(
                out,
                "- Unexplained fields: {} has {unknown} field(s) of class `unknown`.",
                code(&message.id)
            );
        }
    }
    for message in &spec.messages {
        let Some(segmentation) = &message.segmentation else {
            continue;
        };
        if segmentation.agreement < LOW_AGREEMENT_THRESHOLD {
            any = true;
            let _ = writeln!(
                out,
                "- Low segmentation agreement: {} has {:.0}% (below {:.0}%), field boundaries are uncertain.",
                code(&message.id),
                segmentation.agreement * 100.0,
                LOW_AGREEMENT_THRESHOLD * 100.0
            );
        }
    }
    if !context.unexplained.is_empty() {
        any = true;
        let mut indexes = context.unexplained.clone();
        indexes.sort_unstable();
        indexes.dedup();
        let list: Vec<String> = indexes.iter().map(|i| format!("#{i}")).collect();
        let _ = writeln!(
            out,
            "- Unexplained messages: {} not covered by any type ({}).",
            indexes.len(),
            list.join(", ")
        );
    }
    if !any {
        out.push_str("None.\n");
    }
}

fn sorted_flags(flags: &[EntropyFlag]) -> Vec<&EntropyFlag> {
    let mut sorted: Vec<&EntropyFlag> = flags.iter().collect();
    sorted.sort_by_key(|f| (f.message, f.range.start, f.range.end));
    sorted
}

fn hex_preview(bytes: &[u8]) -> String {
    let shown = &bytes[..bytes.len().min(MAX_EXAMPLE_BYTES)];
    let mut text = shown.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ");
    if bytes.len() > shown.len() {
        let _ = write!(text, " ... ({} bytes)", bytes.len());
    }
    text
}

fn opcode_text(opcode: &Opcode) -> String {
    let mask = opcode.mask.map_or_else(String::new, |m| format!(", mask 0x{m:x}"));
    format!(
        "offset {}, width {}, {}{mask}, value 0x{:x}",
        opcode.offset,
        opcode.width,
        endianness_text(opcode.endianness),
        opcode.value
    )
}

fn class_text(class: &SemanticClass) -> String {
    match class {
        SemanticClass::Constant { value } => {
            let hex: String = value.iter().map(|b| format!("{b:02x}")).collect();
            format!("constant `{hex}`")
        }
        SemanticClass::Variants { values } => {
            let list: Vec<String> = values
                .iter()
                .map(|value| format!("`{}`", value.iter().map(|b| format!("{b:02x}")).collect::<String>()))
                .collect();
            format!("variants {{{}}}", list.join(", "))
        }
        SemanticClass::Size => "size".to_string(),
        SemanticClass::Counter => "counter".to_string(),
        SemanticClass::Enumeration { values } => {
            let list: Vec<String> = values.iter().map(u64::to_string).collect();
            format!("enumeration {{{}}}", list.join(", "))
        }
        SemanticClass::String { encoding } => match encoding {
            StringEncoding::Ascii => "string (ascii)".to_string(),
            StringEncoding::Utf8 => "string (utf8)".to_string(),
        },
        SemanticClass::Echo => "echo".to_string(),
        SemanticClass::Timestamp => "timestamp".to_string(),
        SemanticClass::Volatile => "volatile".to_string(),
        SemanticClass::Checksum => "checksum".to_string(),
        SemanticClass::SessionId => "session id".to_string(),
        SemanticClass::Unknown => "unknown".to_string(),
    }
}

fn transport_name(transport: Transport) -> &'static str {
    match transport {
        Transport::Tcp => "TCP",
        Transport::Udp => "UDP",
    }
}

fn direction_text(direction: Direction) -> &'static str {
    match direction {
        Direction::ClientToDevice => "client to device",
        Direction::DeviceToClient => "device to client",
    }
}

fn role_text(role: MessageRole) -> &'static str {
    match role {
        MessageRole::Request => "request",
        MessageRole::Response => "response",
    }
}

fn endianness_text(endianness: Endianness) -> &'static str {
    match endianness {
        Endianness::Big => "big-endian",
        Endianness::Little => "little-endian",
    }
}

fn level_name(level: FidelityLevel) -> &'static str {
    match level {
        FidelityLevel::Replay => "N0 replay",
        FidelityLevel::DynamicFields => "N1 dynamic fields",
        FidelityLevel::ConversationState => "N2 conversation state",
        FidelityLevel::StatefulData => "N3 stateful data",
        FidelityLevel::TimingAndEvents => "N4 timing and events",
        FidelityLevel::Behavior => "N5 behavior",
    }
}

fn fallback_text(reason: FallbackReason) -> &'static str {
    match reason {
        FallbackReason::UnknownRequest => "unknown request",
        FallbackReason::PlanDidNotReproduce => "plan did not reproduce its recordings",
        FallbackReason::UnlinkedWrite => "unlinked write",
    }
}

/// Texto em código inline; ids e nomes vêm da especificação e podem ter crases ou barras verticais.
fn code(text: &str) -> String {
    format!("`{}`", text.replace('`', "'").replace('|', "/"))
}

/// Texto numa célula de tabela: a barra vertical fecharia a célula.
fn cell(text: &str) -> String {
    text.replace('|', "\\|")
}
