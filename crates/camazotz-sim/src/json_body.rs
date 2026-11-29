//! Campos dinâmicos dentro de um corpo JSON: o simulador reescreve só o trecho do valor (timestamp, contador, eco) e
//! deixa o resto do texto como foi gravado, com a mesma ordem de chaves e o mesmo espaçamento.
//!
//! O corpo começa no campo `MessageBody::field` do tipo e termina onde as chaves se equilibram; o que vem depois
//! (um terminador, por exemplo) não é tocado. Os caminhos que o simulador regenera são os de classe `timestamp`,
//! `counter` e `echo`; `constant`, `enumeration`, `list_length` e os demais saem como gravados.

use std::collections::BTreeMap;
use std::ops::Range;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use camazotz_spec::{
    JsonClass, JsonNode, JsonScan, JsonTimestampFormat, JsonType, MessageBody, MessageType, scan_json_prefix,
};

use crate::dynamic::{Measure, Rule, RuleError, Span};
use crate::log::civil_from_days;

const SECONDS_PER_DAY: u64 = 86_400;
/// Tamanho de `aaaa-mm-ddThh:mm:ss`.
const ISO_BASE_WIDTH: usize = 19;
/// Posição do separador entre a data e a hora no ISO 8601.
const ISO_SEPARATOR_AT: usize = 10;
/// Casas decimais que um `f64` de nanossegundos suporta no máximo.
const MAX_FRACTION_DIGITS: usize = 9;
/// O que substitui o valor dinâmico ao comparar mensagens que só diferem nele.
const NEUTRAL: &[u8] = b"0";

/// Como um caminho dinâmico é reescrito.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Dynamic {
    /// Formato e deslocamento em segundos em relação ao "agora" (0 quando o caminho é a base).
    Timestamp(JsonTimestampFormat, i64),
    /// Valor = `start + step * n`, com `n` mensagens do tipo já emitidas na sessão.
    Counter { start: i64, step: i64 },
    /// Copia o valor do caminho `request_path` do corpo do pedido.
    Echo { request_path: String },
}

/// O tipo do pedido e o campo dele que contém o corpo, de onde o eco copia.
#[derive(Debug, Clone)]
struct RequestBody {
    message: MessageType,
    field: usize,
}

/// Troca do trecho `Range` da mensagem pelo texto novo.
type Edit = (Range<usize>, Vec<u8>);

/// Onde o corpo começa na mensagem e o que há nele.
pub(crate) struct BodyScan {
    pub(crate) start: usize,
    pub(crate) scan: JsonScan,
}

/// O corpo reescrito e onde o restante da mensagem andou.
#[derive(Debug)]
pub(crate) struct Patched {
    pub bytes: Vec<u8>,
    /// Fim do corpo na mensagem gravada: o que está daqui em diante mudou de lugar.
    pub boundary: usize,
    /// Quantos bytes o corpo cresceu (negativo: encolheu).
    pub delta: isize,
}

/// Plano de reescrita do corpo JSON de um tipo de mensagem.
#[derive(Debug, Clone)]
pub(crate) struct JsonBodyPlan {
    message: MessageType,
    field: usize,
    paths: BTreeMap<String, Dynamic>,
    request: Option<RequestBody>,
}

impl JsonBodyPlan {
    /// Monta o plano do corpo; `None` quando nenhum caminho precisa ser regenerado. `samples` são as mensagens
    /// gravadas do tipo (a primeira dá o ponto de partida dos contadores); `request` é o tipo pedido respondido e o
    /// corpo dele, quando a especificação descreve um.
    pub(crate) fn build(
        body: &MessageBody,
        message: &MessageType,
        samples: &[&[u8]],
        request: Option<(&MessageType, &MessageBody)>,
    ) -> Option<Self> {
        let first = samples
            .first()
            .and_then(|sample| scan_body(message, body.field, sample).map(|scan| (scan, *sample)));
        let mut paths = BTreeMap::new();
        for field in body.schema.json_fields() {
            let dynamic = match &field.semantics {
                JsonClass::Timestamp { format } => Some(Dynamic::Timestamp(*format, 0)),
                JsonClass::TimestampOffset { format, seconds, .. } => Some(Dynamic::Timestamp(*format, *seconds)),
                JsonClass::Counter { step } => first
                    .as_ref()
                    .and_then(|(body, bytes)| counter_start(bytes, body, &field.path))
                    .map(|start| Dynamic::Counter {
                        start,
                        step: step.unwrap_or(1),
                    }),
                JsonClass::Echo { request_path } if request.is_some() => Some(Dynamic::Echo {
                    request_path: request_path.clone(),
                }),
                _ => None,
            };
            if let Some(dynamic) = dynamic {
                paths.insert(field.path.clone(), dynamic);
            }
        }
        if paths.is_empty() {
            return None;
        }
        Some(Self {
            message: message.clone(),
            field: body.field,
            paths,
            request: request.map(|(message, body)| RequestBody {
                message: message.clone(),
                field: body.field,
            }),
        })
    }

    /// Reescreve os caminhos dinâmicos de `recorded`. `emitted` é quantas mensagens do tipo a sessão já emitiu e
    /// `request` o pedido respondido. Erro quando o corpo gravado deixa de ser JSON ou o eco não acha o corpo do pedido.
    pub(crate) fn apply(
        &self,
        recorded: &[u8],
        request: Option<&[u8]>,
        emitted: u64,
        now: SystemTime,
    ) -> Result<Patched, RuleError> {
        let BodyScan { start, scan } = scan_body(&self.message, self.field, recorded).ok_or(RuleError)?;
        let request_scan = self.request_scan(request)?;
        let mut edits: Vec<Edit> = Vec::new();
        for node in scan.nodes.iter().filter(|node| is_scalar(node)) {
            let Some(dynamic) = self.paths.get(&node.path) else {
                continue;
            };
            let span = shifted(&node.span, start);
            let edit = match dynamic {
                // O caminho derivado parte do mesmo "agora" da base mais o deslocamento gravado: a diferença se mantém.
                Dynamic::Timestamp(format, seconds) => {
                    timestamp_edit(*format, recorded, node, span, shift_time(now, *seconds))?
                }
                Dynamic::Counter { start, step } => Some((span, counter_text(*start, *step, emitted)?)),
                Dynamic::Echo { request_path } => request_scan
                    .as_ref()
                    .and_then(|(body, bytes)| echoed_value(bytes, body, request_path))
                    .map(|value| (span, value)),
            };
            edits.extend(edit);
        }
        let mut bytes = recorded.to_vec();
        edits.sort_by_key(|(range, _)| range.start);
        if edits.windows(2).any(|pair| pair[0].0.end > pair[1].0.start) {
            return Err(RuleError);
        }
        for (range, text) in edits.into_iter().rev() {
            bytes.splice(range, text);
        }
        let boundary = start + scan.root.end;
        let delta = isize::try_from(bytes.len()).map_err(|_| RuleError)?
            - isize::try_from(recorded.len()).map_err(|_| RuleError)?;
        Ok(Patched { bytes, boundary, delta })
    }

    /// `bytes` com o valor dos caminhos dinâmicos trocado por um valor neutro, para comparar mensagens que só diferem
    /// neles. Sem corpo JSON legível, devolve `bytes` como veio.
    pub(crate) fn neutralize(&self, bytes: &[u8]) -> Vec<u8> {
        let Some(BodyScan { start, scan }) = scan_body(&self.message, self.field, bytes) else {
            return bytes.to_vec();
        };
        let mut neutral = bytes.to_vec();
        let mut spans: Vec<Range<usize>> = scan
            .nodes
            .iter()
            .filter(|node| is_scalar(node) && self.paths.contains_key(&node.path))
            .map(|node| shifted(&node.span, start))
            .collect();
        spans.sort_by_key(|span| std::cmp::Reverse(span.start));
        for span in spans {
            neutral.splice(span, NEUTRAL.iter().copied());
        }
        neutral
    }

    fn request_scan<'a>(&self, request: Option<&'a [u8]>) -> Result<Option<(BodyScan, &'a [u8])>, RuleError> {
        let (Some(source), Some(bytes)) = (&self.request, request) else {
            return Ok(None);
        };
        scan_body(&source.message, source.field, bytes)
            .map(|scan| Some((scan, bytes)))
            .ok_or(RuleError)
    }
}

/// As regras que ficam depois do corpo andam junto com ele quando o corpo muda de tamanho.
pub(crate) fn shift_rules(rules: &[Rule], boundary: usize, delta: isize) -> Result<Vec<Rule>, RuleError> {
    let moved = |offset: usize| -> Result<usize, RuleError> {
        if offset < boundary {
            return Ok(offset);
        }
        offset.checked_add_signed(delta).ok_or(RuleError)
    };
    rules
        .iter()
        .map(|rule| match *rule {
            Rule::Size {
                place,
                measure,
                scale,
                delta,
                field,
            } => Ok(Rule::Size {
                place: crate::wire::Place {
                    offset: moved(place.offset)?,
                    ..place
                },
                // Um tamanho que mede só o campo seguinte não vê o corpo crescer: largura gravada seria falsa.
                measure: match measure {
                    Measure::NextField { .. } if place.end().is_some_and(|end| end >= boundary) => {
                        return Err(RuleError);
                    }
                    other => other,
                },
                scale,
                delta,
                field,
            }),
            Rule::Counter {
                place,
                start,
                step,
                field,
            } => Ok(Rule::Counter {
                place: crate::wire::Place {
                    offset: moved(place.offset)?,
                    ..place
                },
                start,
                step,
                field,
            }),
            Rule::Echo {
                target,
                source,
                field,
                source_field,
                delimiter,
            } => Ok(Rule::Echo {
                target: Span {
                    offset: moved(target.offset)?,
                    ..target
                },
                source,
                field,
                source_field,
                delimiter,
            }),
            Rule::Timestamp {
                target,
                layout,
                field,
                delimiter,
            } => Ok(Rule::Timestamp {
                target: Span {
                    offset: moved(target.offset)?,
                    ..target
                },
                layout,
                field,
                delimiter,
            }),
            Rule::Checksum { rule, target, field } => Ok(Rule::Checksum {
                rule,
                target: Span {
                    offset: moved(target.offset)?,
                    ..target
                },
                field,
            }),
            Rule::SessionId { target, origin, field } => Ok(Rule::SessionId {
                target: Span {
                    offset: moved(target.offset)?,
                    ..target
                },
                origin,
                field,
            }),
        })
        .collect()
}

/// Intervalo (aspas incluídas) do escalar de `path` no corpo JSON de `bytes`; `None` sem corpo legível ou sem o caminho.
pub(crate) fn scalar_span(message: &MessageType, field: usize, bytes: &[u8], path: &str) -> Option<Range<usize>> {
    let BodyScan { start, scan } = scan_body(message, field, bytes)?;
    let node = scan.nodes.iter().find(|node| is_scalar(node) && node.path == path)?;
    Some(shifted(&node.span, start))
}

/// Troca o texto dos escalares indicados (caminho, texto novo) no corpo JSON de `recorded`. `None` quando o corpo não é
/// legível ou algum caminho não existe nele.
pub(crate) fn replace_scalars(
    message: &MessageType,
    field: usize,
    recorded: &[u8],
    edits: &[(&str, Vec<u8>)],
) -> Option<Patched> {
    let BodyScan { start, scan } = scan_body(message, field, recorded)?;
    let mut spans: Vec<(Range<usize>, &[u8])> = Vec::with_capacity(edits.len());
    for (path, text) in edits {
        let node = scan.nodes.iter().find(|node| is_scalar(node) && node.path == *path)?;
        spans.push((shifted(&node.span, start), text));
    }
    spans.sort_by_key(|(range, _)| std::cmp::Reverse(range.start));
    let mut bytes = recorded.to_vec();
    for (range, text) in spans {
        bytes.splice(range, text.iter().copied());
    }
    let delta = isize::try_from(bytes.len()).ok()? - isize::try_from(recorded.len()).ok()?;
    Some(Patched {
        bytes,
        boundary: start + scan.root.end,
        delta,
    })
}

/// Onde o corpo começa em `bytes` e o que há nele; `None` quando o campo não existe ou o corpo não é JSON.
pub(crate) fn scan_body(message: &MessageType, field: usize, bytes: &[u8]) -> Option<BodyScan> {
    let layout = message.resolved(bytes)?;
    let start = layout.fields.get(field)?.offset;
    let scan = scan_json_prefix(bytes.get(start..)?)?;
    Some(BodyScan { start, scan })
}

fn is_scalar(node: &JsonNode) -> bool {
    !matches!(node.kind, JsonType::Object | JsonType::Array)
}

fn shifted(span: &Range<usize>, start: usize) -> Range<usize> {
    start + span.start..start + span.end
}

/// O valor do contador na primeira amostra, de onde a sequência parte.
fn counter_start(bytes: &[u8], body: &BodyScan, path: &str) -> Option<i64> {
    let node = body.scan.nodes.iter().find(|node| node.path == path)?;
    let text = std::str::from_utf8(bytes.get(shifted(&node.span, body.start))?).ok()?;
    text.parse().ok()
}

fn counter_text(start: i64, step: i64, emitted: u64) -> Result<Vec<u8>, RuleError> {
    let value = i128::from(start) + i128::from(step) * i128::from(emitted);
    i64::try_from(value)
        .map(|value| value.to_string().into_bytes())
        .map_err(|_| RuleError)
}

/// O texto do valor do corpo do pedido no caminho dado, como está no pedido (aspas incluídas).
fn echoed_value(bytes: &[u8], body: &BodyScan, path: &str) -> Option<Vec<u8>> {
    let node = body.scan.nodes.iter().find(|node| node.path == path)?;
    bytes.get(shifted(&node.span, body.start)).map(<[u8]>::to_vec)
}

/// Horário em UTC, decomposto.
struct Civil {
    year: u64,
    month: u64,
    day: u64,
    hour: u64,
    minute: u64,
    second: u64,
    nanos: u32,
}

impl Civil {
    fn of(now: SystemTime) -> Self {
        let since_epoch = now.duration_since(UNIX_EPOCH).unwrap_or_default();
        let seconds = since_epoch.as_secs();
        let (year, month, day) = civil_from_days(seconds / SECONDS_PER_DAY);
        let in_day = seconds % SECONDS_PER_DAY;
        Self {
            year,
            month,
            day,
            hour: in_day / 3600,
            minute: in_day % 3600 / 60,
            second: in_day % 60,
            nanos: since_epoch.subsec_nanos(),
        }
    }

    /// Fração de segundo com `digits` casas, truncada.
    fn fraction(&self, digits: usize) -> String {
        if digits == 0 {
            return String::new();
        }
        let scaled = self.nanos / 10u32.pow(u32::try_from(MAX_FRACTION_DIGITS - digits).unwrap_or(0));
        format!(".{scaled:0digits$}")
    }
}

/// `now` deslocado por `seconds` (negativo volta no tempo).
fn shift_time(now: SystemTime, seconds: i64) -> SystemTime {
    let delta = Duration::from_secs(seconds.unsigned_abs());
    if seconds >= 0 {
        now + delta
    } else {
        now.checked_sub(delta).unwrap_or(UNIX_EPOCH)
    }
}

/// O trecho de `node` que muda e o texto novo, no formato e na unidade da amostra gravada.
fn timestamp_edit(
    format: JsonTimestampFormat,
    recorded: &[u8],
    node: &JsonNode,
    span: Range<usize>,
    now: SystemTime,
) -> Result<Option<Edit>, RuleError> {
    let sample = recorded.get(span.clone()).ok_or(RuleError)?;
    let civil = Civil::of(now);
    let since_epoch = now.duration_since(UNIX_EPOCH).unwrap_or_default();
    let edit = match format {
        JsonTimestampFormat::EpochSeconds if matches!(node.kind, JsonType::Integer | JsonType::Number) => {
            let digits = fraction_digits(sample);
            if digits > MAX_FRACTION_DIGITS {
                return Err(RuleError);
            }
            let text = format!("{}{}", since_epoch.as_secs(), civil.fraction(digits));
            Some((span, text))
        }
        JsonTimestampFormat::EpochMillis if node.kind == JsonType::Integer => {
            Some((span, since_epoch.as_millis().to_string()))
        }
        JsonTimestampFormat::DateDmy if node.kind == JsonType::String => {
            let inner = padded_inner(sample, &span).ok_or(RuleError)?;
            Some((inner, format!("{:02}/{:02}/{:04}", civil.day, civil.month, civil.year)))
        }
        JsonTimestampFormat::TimeHms if node.kind == JsonType::String => {
            let inner = padded_inner(sample, &span).ok_or(RuleError)?;
            Some((
                inner,
                format!("{:02}:{:02}:{:02}", civil.hour, civil.minute, civil.second),
            ))
        }
        JsonTimestampFormat::Iso8601 if node.kind == JsonType::String => {
            let inner = padded_inner(sample, &span).ok_or(RuleError)?;
            let text = iso_text(recorded.get(inner.clone()).ok_or(RuleError)?, &civil)?;
            Some((inner, text))
        }
        // O caminho deixou de ter o tipo do formato: sem como escrever o horário, falha em vez de adivinhar.
        _ => return Err(RuleError),
    };
    Ok(edit.map(|(range, text)| (range, text.into_bytes())))
}

/// Casas depois do ponto decimal de um número em texto.
fn fraction_digits(number: &[u8]) -> usize {
    number
        .iter()
        .position(|byte| *byte == b'.')
        .map_or(0, |dot| number.len() - dot - 1)
}

/// O trecho de uma string JSON sem as aspas e sem o preenchimento de espaços nas pontas.
fn padded_inner(string: &[u8], span: &Range<usize>) -> Option<Range<usize>> {
    let inner = string.strip_prefix(b"\"")?.strip_suffix(b"\"")?;
    let leading = inner.iter().take_while(|byte| **byte == b' ').count();
    let trailing = inner.iter().rev().take_while(|byte| **byte == b' ').count();
    if leading == inner.len() {
        return None;
    }
    Some(span.start + 1 + leading..span.end - 1 - trailing)
}

/// O ISO 8601 de `civil` com o separador, as casas de fração e o sufixo de fuso da amostra. O fuso só pode ser UTC
/// (`Z`, `+00:00` ou ausente): outro deslocamento não se reproduz sem inventar o fuso.
fn iso_text(sample: &[u8], civil: &Civil) -> Result<String, RuleError> {
    if sample.len() < ISO_BASE_WIDTH {
        return Err(RuleError);
    }
    let separator = char::from(sample[ISO_SEPARATOR_AT]);
    let rest = &sample[ISO_BASE_WIDTH..];
    let digits = match rest.split_first() {
        Some((b'.', fraction)) => fraction.iter().take_while(|byte| byte.is_ascii_digit()).count(),
        _ => 0,
    };
    if digits > MAX_FRACTION_DIGITS {
        return Err(RuleError);
    }
    let zone = if digits == 0 { rest } else { &rest[digits + 1..] };
    let utc = zone.is_empty()
        || zone == b"Z"
        || (matches!(zone.first(), Some(b'+' | b'-')) && zone[1..].iter().all(|byte| matches!(byte, b'0' | b':')));
    if !utc {
        return Err(RuleError);
    }
    let zone = std::str::from_utf8(zone).map_err(|_| RuleError)?;
    Ok(format!(
        "{:04}-{:02}-{:02}{separator}{:02}:{:02}:{:02}{}{zone}",
        civil.year,
        civil.month,
        civil.day,
        civil.hour,
        civil.minute,
        civil.second,
        civil.fraction(digits),
    ))
}
