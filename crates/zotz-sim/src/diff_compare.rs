//! Comparação de duas respostas segundo a especificação: o que cada classe de campo exige para duas respostas serem
//! equivalentes. Usada por `diff` (referência contra candidato) e pelo teste de aceitação (esperado contra recebido).

use std::collections::HashSet;

use serde::Serialize;
use zotz_spec::{Direction, Field, FieldRule, MessageRole, MessageType, SemanticClass, Spec, TimestampFormat};

use crate::diff_body::{BodyVerdict, compare_bodies, has_timestamps};
use crate::diff_rules::{
    CounterTracker, LENGTH_FIELD, MESSAGE_FIELD, RESPONSE_FIELD, check_field, field_bytes, field_value, match_type,
    to_hex,
};
use crate::plan::answered_request;
use crate::timestamp::{distance_seconds, parse_seconds};

/// Diferença máxima, em segundos, entre o timestamp do candidato e o da referência. Os dois lados respondem ao mesmo
/// pedido quase ao mesmo tempo; mais que isso é relógio errado ou formato errado, não atraso.
pub const TIMESTAMP_TOLERANCE_SECONDS: i64 = 5;

/// Natureza de uma divergência.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DivergenceKind {
    /// Constante, enumeração, texto ou campo desconhecido com valores diferentes.
    Value,
    /// Tamanho, contador, eco ou timestamp do candidato fora da regra.
    Rule,
    /// Tamanho total diferente, em tipo sem campo de tamanho.
    Length,
    /// Os dois lados casam tipos diferentes (ou só um casa).
    Type,
    /// Um lado respondeu e o outro não.
    Missing,
}

/// Uma diferença entre as duas respostas de um mesmo pedido.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Divergence {
    /// Posição do pedido na sequência, a partir de 0.
    pub exchange: usize,
    pub message_type: Option<String>,
    /// Nome do campo da especificação, ou um dos nomes reservados entre `<>`.
    pub field: String,
    pub kind: DivergenceKind,
    /// Bytes em hexadecimal (tamanhos em decimal, em divergência de tamanho); ausente quando não há resposta.
    pub reference: Option<String>,
    pub candidate: Option<String>,
    pub detail: Option<String>,
}

/// Aviso de que a comparação foi menos rigorosa do que a especificação gostaria.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub struct Warning {
    pub message_type: Option<String>,
    pub field: String,
    pub note: String,
}

/// Resultado da comparação de um par de respostas.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Comparison {
    pub divergences: Vec<Divergence>,
}

/// Estado da comparação ao longo da sessão: contadores de cada lado e avisos já dados.
pub struct Comparer<'a> {
    spec: &'a Spec,
    reference_counters: CounterTracker,
    candidate_counters: CounterTracker,
    warnings: Vec<Warning>,
    warned: HashSet<Warning>,
    /// Os dois lados são dispositivos sob teste: o eco da referência também tem de repetir o pedido.
    check_reference_echo: bool,
    /// A referência é uma gravação antiga e o simulador escreve a hora de agora: o timestamp não se compara.
    skip_timestamps: bool,
}

impl<'a> Comparer<'a> {
    pub fn new(spec: &'a Spec) -> Self {
        Self {
            spec,
            reference_counters: CounterTracker::default(),
            candidate_counters: CounterTracker::default(),
            warnings: Vec::new(),
            warned: HashSet::new(),
            check_reference_echo: false,
            skip_timestamps: false,
        }
    }

    pub fn checking_reference_echo(mut self) -> Self {
        self.check_reference_echo = true;
        self
    }

    /// Não confere timestamps contra a referência (a gravação tem a hora da época; o simulador, a de agora).
    pub fn skipping_timestamps(mut self) -> Self {
        self.skip_timestamps = true;
        self
    }

    pub fn into_warnings(self) -> Vec<Warning> {
        self.warnings
    }

    fn warn(&mut self, message_type: Option<&str>, field: &str, note: &str) {
        let warning = Warning {
            message_type: message_type.map(str::to_string),
            field: field.to_string(),
            note: note.to_string(),
        };
        if self.warned.insert(warning.clone()) {
            self.warnings.push(warning);
        }
    }

    /// Compara as respostas do pedido `exchange`; `None` é a ausência de resposta de um lado.
    ///
    /// `request` é o pedido que as duas respostas respondem, quando o chamador o tem: o eco do candidato é conferido
    /// contra ele. Sem pedido, o eco cai para igualdade com a referência, com aviso.
    pub fn compare(
        &mut self,
        exchange: usize,
        request: Option<&[u8]>,
        reference: Option<&[u8]>,
        candidate: Option<&[u8]>,
    ) -> Comparison {
        let (reference, candidate) = match (reference, candidate) {
            (None, None) => return Comparison::default(),
            (Some(reference), Some(candidate)) => (reference, candidate),
            (reference, candidate) => {
                let divergence = Divergence {
                    exchange,
                    message_type: None,
                    field: RESPONSE_FIELD.to_string(),
                    kind: DivergenceKind::Missing,
                    reference: reference.map(to_hex),
                    candidate: candidate.map(to_hex),
                    detail: Some(if reference.is_some() {
                        "candidate did not answer".to_string()
                    } else {
                        "candidate answered where the reference did not".to_string()
                    }),
                };
                return Comparison {
                    divergences: vec![divergence],
                };
            }
        };
        let spec = self.spec;
        let reference_type = match_type(spec, Direction::DeviceToClient, Some(MessageRole::Response), reference);
        let candidate_type = match_type(spec, Direction::DeviceToClient, Some(MessageRole::Response), candidate);
        match (reference_type, candidate_type) {
            (Some(left), Some(right)) if left.id == right.id => {
                self.compare_fields(exchange, left, request, reference, candidate)
            }
            (None, None) => self.compare_unexplained(exchange, reference, candidate),
            (left, right) => Comparison {
                divergences: vec![Divergence {
                    exchange,
                    message_type: left.map(|found| found.id.clone()),
                    field: MESSAGE_FIELD.to_string(),
                    kind: DivergenceKind::Type,
                    reference: Some(to_hex(reference)),
                    candidate: Some(to_hex(candidate)),
                    detail: Some(format!(
                        "reference matches {}, candidate matches {}",
                        left.map_or("no type", |found| found.id.as_str()),
                        right.map_or("no type", |found| found.id.as_str())
                    )),
                }],
            },
        }
    }

    /// Nenhum tipo explica a resposta: só resta igualdade de bytes, e isso é dito.
    fn compare_unexplained(&mut self, exchange: usize, reference: &[u8], candidate: &[u8]) -> Comparison {
        self.warn(
            None,
            MESSAGE_FIELD,
            "no message type explains the response; compared byte for byte",
        );
        if reference == candidate {
            return Comparison::default();
        }
        Comparison {
            divergences: vec![Divergence {
                exchange,
                message_type: None,
                field: MESSAGE_FIELD.to_string(),
                kind: DivergenceKind::Value,
                reference: Some(to_hex(reference)),
                candidate: Some(to_hex(candidate)),
                detail: None,
            }],
        }
    }

    fn compare_fields(
        &mut self,
        exchange: usize,
        message_type: &MessageType,
        request: Option<&[u8]>,
        reference: &[u8],
        candidate: &[u8],
    ) -> Comparison {
        let spec = self.spec;
        let id = message_type.id.as_str();
        // Campos de largura variável mudam de lugar de uma mensagem para outra: cada lado é medido no próprio layout.
        let (Some(reference_layout), Some(candidate_layout)) = (
            message_type.resolved_layout(reference),
            message_type.resolved_layout(candidate),
        ) else {
            return Comparison {
                divergences: vec![Divergence {
                    exchange,
                    message_type: Some(id.to_string()),
                    field: MESSAGE_FIELD.to_string(),
                    kind: DivergenceKind::Value,
                    reference: Some(to_hex(reference)),
                    candidate: Some(to_hex(candidate)),
                    detail: Some("message does not fit the field layout of the type".to_string()),
                }],
            };
        };
        let mut divergences = Vec::new();
        let mut divergence =
            |field: &str, kind, left: Option<String>, right: Option<String>, detail: Option<String>| {
                divergences.push(Divergence {
                    exchange,
                    message_type: Some(id.to_string()),
                    field: field.to_string(),
                    kind,
                    reference: left,
                    candidate: right,
                    detail,
                });
            };

        let has_size = reference_layout
            .fields
            .iter()
            .any(|field| matches!(field.semantics, SemanticClass::Size));
        if !has_size && reference.len() != candidate.len() {
            divergence(
                LENGTH_FIELD,
                DivergenceKind::Length,
                Some(reference.len().to_string()),
                Some(candidate.len().to_string()),
                None,
            );
        }

        let mut pending_warnings: Vec<(String, &'static str)> = Vec::new();
        let fields = reference_layout.fields.iter().zip(&candidate_layout.fields);
        for (index, (field, candidate_field)) in fields.enumerate() {
            // Um corpo JSON com data ou hora: cada lado escreve o próprio relógio, então igualdade de bytes não serve.
            let body = spec
                .bodies
                .iter()
                .find(|body| body.message == id && body.field == index && has_timestamps(&body.schema));
            if let (Some(body), Some(left), Some(right)) = (
                body,
                field_bytes(reference, field),
                field_bytes(candidate, candidate_field),
            ) {
                if self.skip_timestamps {
                    pending_warnings.push((
                        field.name.clone(),
                        "timestamps in the body not compared with the recording",
                    ));
                }
                let (kind, reason) = match compare_bodies(&body.schema, left, right, self.skip_timestamps) {
                    BodyVerdict::Holds => continue,
                    BodyVerdict::Differs => (DivergenceKind::Value, None),
                    BodyVerdict::Violates(reason) => (DivergenceKind::Rule, Some(reason)),
                };
                divergence(&field.name, kind, Some(to_hex(left)), Some(to_hex(right)), reason);
                continue;
            }
            match &field.semantics {
                SemanticClass::Counter => {
                    // Contador é equivalente quando o candidato segue a mesma regra da referência: o mesmo valor ou
                    // o mesmo passo em relação à resposta anterior, não um avanço absoluto.
                    let left = field_bytes(reference, field);
                    let right = field_bytes(candidate, candidate_field);
                    let value = |bytes: &[u8], at: &Field| field_value(bytes, at.offset, at.width, at.endianness);
                    let (Some(left_value), Some(right_value)) =
                        (value(reference, field), value(candidate, candidate_field))
                    else {
                        divergence(
                            &field.name,
                            DivergenceKind::Rule,
                            left.map(to_hex),
                            right.map(to_hex),
                            Some("message too short for the field".to_string()),
                        );
                        continue;
                    };
                    let left_step = self.reference_counters.step(id, field, left_value);
                    let right_step = self.candidate_counters.step(id, field, right_value);
                    let same_rule = left_value == right_value || left_step == right_step;
                    if !same_rule {
                        divergence(
                            &field.name,
                            DivergenceKind::Rule,
                            left.map(to_hex),
                            right.map(to_hex),
                            Some("does not follow the reference's step".to_string()),
                        );
                    }
                }
                SemanticClass::Size | SemanticClass::Checksum => {
                    let on_reference = check_field(id, field, reference, &mut self.reference_counters);
                    let on_candidate = check_field(id, candidate_field, candidate, &mut self.candidate_counters);
                    if on_reference.is_some() {
                        pending_warnings.push((field.name.clone(), "rule does not hold on the reference"));
                    }
                    if let Some(reason) = on_candidate {
                        divergence(
                            &field.name,
                            DivergenceKind::Rule,
                            field_bytes(reference, field).map(to_hex),
                            field_bytes(candidate, candidate_field).map(to_hex),
                            Some(reason),
                        );
                    }
                }
                SemanticClass::Echo => {
                    let left = field_bytes(reference, field);
                    let right = field_bytes(candidate, candidate_field);
                    let expected = request.and_then(|request| echo_source(spec, message_type, field, request));
                    if request.is_none() || expected.is_none() {
                        pending_warnings.push((
                            field.name.clone(),
                            "echo compared with the reference: no request to check it against",
                        ));
                    }
                    if self.check_reference_echo && expected.is_some() && left != expected {
                        divergence(
                            &field.name,
                            DivergenceKind::Rule,
                            left.map(to_hex),
                            right.map(to_hex),
                            Some("reference does not repeat the request field".to_string()),
                        );
                    }
                    // O candidato tem que repetir o campo do pedido; sem pedido, o que a referência repetiu.
                    let wanted = expected.or(left);
                    if right != wanted {
                        divergence(
                            &field.name,
                            DivergenceKind::Rule,
                            left.map(to_hex),
                            right.map(to_hex),
                            Some("does not repeat the request field".to_string()),
                        );
                    }
                }
                SemanticClass::Timestamp if self.skip_timestamps => {
                    pending_warnings.push((field.name.clone(), "timestamp not compared with the recording"));
                }
                SemanticClass::Timestamp => {
                    let left = field_bytes(reference, field);
                    let right = field_bytes(candidate, candidate_field);
                    match timestamp_verdict(field, left, right) {
                        TimestampVerdict::Holds => {}
                        TimestampVerdict::ReferenceUnreadable => {
                            pending_warnings.push((
                                field.name.clone(),
                                "timestamp on the reference is not in the rule's format",
                            ));
                        }
                        TimestampVerdict::Violates(reason) => divergence(
                            &field.name,
                            DivergenceKind::Rule,
                            left.map(to_hex),
                            right.map(to_hex),
                            Some(reason),
                        ),
                    }
                }
                SemanticClass::Volatile => {
                    pending_warnings.push((field.name.clone(), "volatile field ignored"));
                }
                SemanticClass::SessionId => {
                    pending_warnings.push((field.name.clone(), "session id ignored"));
                }
                class => {
                    if matches!(class, SemanticClass::Unknown) {
                        pending_warnings.push((field.name.clone(), "unknown field compared by equality"));
                    }
                    let left = field_bytes(reference, field);
                    let right = field_bytes(candidate, candidate_field);
                    if left != right {
                        divergence(
                            &field.name,
                            DivergenceKind::Value,
                            left.map(to_hex),
                            right.map(to_hex),
                            None,
                        );
                    }
                }
            }
        }

        for (start, end) in uncovered_ranges(&reference_layout, reference.len()) {
            let (Some(left), Some(right)) = (reference.get(start..end), candidate.get(start..end)) else {
                continue;
            };
            let name = format!("bytes[{start}..{end}]");
            pending_warnings.push((name.clone(), "bytes outside every field compared by equality"));
            if left != right {
                divergence(
                    &name,
                    DivergenceKind::Value,
                    Some(to_hex(left)),
                    Some(to_hex(right)),
                    None,
                );
            }
        }

        for (field, note) in pending_warnings {
            self.warn(Some(id), &field, note);
        }
        Comparison { divergences }
    }
}

/// O campo do pedido que o eco repete, quando a regra o aponta e o pedido o contém.
fn echo_source<'a>(spec: &Spec, message_type: &MessageType, field: &Field, request: &'a [u8]) -> Option<&'a [u8]> {
    let Some(FieldRule::Echo(echo)) = field.rule else {
        return None;
    };
    let request_type = answered_request(spec, message_type, Some(request))?;
    let request_layout = request_type.resolved_layout(request)?;
    field_bytes(request, request_layout.fields.get(echo.request_field)?)
}

enum TimestampVerdict {
    Holds,
    /// A referência não tem o formato da regra: não há com o que medir a tolerância.
    ReferenceUnreadable,
    Violates(String),
}

/// Timestamp do candidato: formato válido e dentro da tolerância em relação à referência.
fn timestamp_verdict(field: &Field, reference: Option<&[u8]>, candidate: Option<&[u8]>) -> TimestampVerdict {
    let format = match field.rule {
        Some(FieldRule::Timestamp(rule)) => rule.format,
        _ => TimestampFormat::Iso8601,
    };
    let name = format!("{format:?}");
    let Some(candidate_seconds) = candidate.and_then(|bytes| parse_seconds(format, bytes)) else {
        return TimestampVerdict::Violates(format!("not a valid {name} timestamp"));
    };
    let Some(reference_seconds) = reference.and_then(|bytes| parse_seconds(format, bytes)) else {
        return TimestampVerdict::ReferenceUnreadable;
    };
    let gap = distance_seconds(format, candidate_seconds, reference_seconds);
    if gap > TIMESTAMP_TOLERANCE_SECONDS {
        return TimestampVerdict::Violates(format!(
            "differs from the reference by {gap} s (tolerance {TIMESTAMP_TOLERANCE_SECONDS} s)"
        ));
    }
    TimestampVerdict::Holds
}

/// Trechos de `0..length` que nenhum campo cobre.
fn uncovered_ranges(message_type: &MessageType, length: usize) -> Vec<(usize, usize)> {
    let mut spans: Vec<(usize, usize)> = message_type
        .fields
        .iter()
        .map(|field| {
            (
                field.offset.min(length),
                field.offset.saturating_add(field.width).min(length),
            )
        })
        .collect();
    spans.sort_unstable();
    let mut gaps = Vec::new();
    let mut cursor = 0;
    for (start, end) in spans {
        if start > cursor {
            gaps.push((cursor, start));
        }
        cursor = cursor.max(end);
    }
    if cursor < length {
        gaps.push((cursor, length));
    }
    gaps
}
