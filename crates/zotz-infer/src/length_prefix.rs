//! Detector de prefixo de tamanho: campo de 1, 2 ou 4 bytes (big ou little endian) ou varint, em qualquer posição
//! perto do início da mensagem, contando a mensagem inteira ou só o que vem depois do campo.

use std::cmp::Reverse;
use std::ops::Range;

use crate::framing::{
    Decision, Endianness, Framing, LengthCounts, LengthEncoding, LengthPrefix, MAX_MESSAGE_BYTES, MAX_REMAINDER_SHARE,
    MIN_MESSAGES, Regularity, Split, confidence_from_count, header_regularity, is_printable,
};

/// Posição mais distante do início da mensagem em que se procura o campo de tamanho.
const MAX_FIELD_OFFSET: usize = 8;
/// Bytes de um varint: o mesmo teto de 4 grupos do MQTT, que cobre mensagens de até 256 MiB.
const MAX_VARINT_BYTES: usize = 4;
/// Quantos bytes do início da mensagem entram na checagem de regularidade.
const HEADER_WINDOW: usize = 16;

/// Lê o campo de tamanho de `message_start + offset`. `None` se os bytes ainda não estão todos no fluxo;
/// `Some(Err(()))` se o varint não termina em `MAX_VARINT_BYTES`.
fn read_field(data: &[u8], message_start: usize, prefix: &LengthPrefix) -> Option<Result<(usize, usize), ()>> {
    let field_start = message_start + prefix.offset;
    match prefix.encoding {
        LengthEncoding::Fixed { width, endianness } => {
            let field = data.get(field_start..field_start + usize::from(width))?;
            let value = match endianness {
                Endianness::Big => field.iter().fold(0usize, |acc, byte| (acc << 8) | usize::from(*byte)),
                Endianness::Little => field
                    .iter()
                    .rev()
                    .fold(0usize, |acc, byte| (acc << 8) | usize::from(*byte)),
            };
            Some(Ok((value, field_start + usize::from(width))))
        }
        LengthEncoding::Varint => {
            let mut value = 0usize;
            for index in 0..MAX_VARINT_BYTES {
                let byte = *data.get(field_start + index)?;
                value |= usize::from(byte & 0x7F) << (7 * index);
                if byte & 0x80 == 0 {
                    return Some(Ok((value, field_start + index + 1)));
                }
            }
            Some(Err(()))
        }
    }
}

/// Aplica o prefixo de tamanho ao fluxo, a partir do byte 0.
pub(crate) fn split(data: &[u8], prefix: &LengthPrefix) -> Split {
    let mut messages = Vec::new();
    let mut position = 0;
    while position < data.len() {
        let Some(field) = read_field(data, position, prefix) else {
            break;
        };
        let Ok((value, field_end)) = field else {
            return Split::finish(messages, position, data.len(), true);
        };
        let header = field_end - position;
        let total = match prefix.counts {
            LengthCounts::BytesAfterField => header.saturating_add(value),
            LengthCounts::WholeMessage => value,
        };
        if total < header || total > MAX_MESSAGE_BYTES {
            return Split::finish(messages, position, data.len(), true);
        }
        if position + total > data.len() {
            break;
        }
        messages.push(position..position + total);
        position += total;
    }
    Split::finish(messages, position, data.len(), false)
}

fn candidates() -> Vec<LengthPrefix> {
    let mut encodings: Vec<LengthEncoding> = Vec::new();
    for width in [4u8, 2, 1] {
        for endianness in [Endianness::Big, Endianness::Little] {
            if width == 1 && endianness == Endianness::Little {
                continue;
            }
            encodings.push(LengthEncoding::Fixed { width, endianness });
        }
    }
    encodings.push(LengthEncoding::Varint);
    let mut all = Vec::new();
    for offset in 0..=MAX_FIELD_OFFSET {
        for encoding in &encodings {
            for counts in [LengthCounts::BytesAfterField, LengthCounts::WholeMessage] {
                all.push(LengthPrefix {
                    offset,
                    encoding: *encoding,
                    counts,
                });
            }
        }
    }
    // Quando duas leituras dão as mesmas fronteiras, vale a de campo mais largo e mais perto do início.
    all.sort_by_key(|candidate| (Reverse(field_width(candidate)), candidate.offset));
    all
}

fn field_width(prefix: &LengthPrefix) -> usize {
    match prefix.encoding {
        LengthEncoding::Fixed { width, .. } => usize::from(width),
        LengthEncoding::Varint => 1,
    }
}

/// Fração mínima de bytes imprimíveis para tratar o fluxo como texto.
const MIN_TEXT_SHARE: f32 = 0.9;

/// Num fluxo de texto, um "campo de tamanho" feito só de caracteres legíveis é texto comum caindo por acaso numa
/// leitura que fecha, não um prefixo de tamanho.
fn field_reads_as_text(fit: &Fit, prefix: &LengthPrefix) -> bool {
    let width = match prefix.encoding {
        LengthEncoding::Fixed { width, .. } => usize::from(width),
        LengthEncoding::Varint => 1,
    };
    fit.starts.iter().all(|(data, start)| {
        data.get(start + prefix.offset..start + prefix.offset + width)
            .is_some_and(|field| field.iter().all(|byte| is_printable(*byte)))
    })
}

/// Resultado de um candidato sobre todos os fluxos do grupo.
struct Fit<'a> {
    prefix: LengthPrefix,
    /// Início de cada mensagem, com o fluxo a que pertence.
    starts: Vec<(&'a [u8], usize)>,
    boundaries: Vec<Vec<Range<usize>>>,
    messages: usize,
    partial_streams: usize,
    remainder_bytes: usize,
    min_total: usize,
}

fn fit<'a>(streams: &[&'a [u8]], prefix: LengthPrefix) -> Option<Fit<'a>> {
    let mut boundaries = Vec::new();
    let mut starts = Vec::new();
    let mut partial_streams = 0;
    let mut remainder_bytes = 0;
    let mut min_total = usize::MAX;
    let mut messages = 0;
    for stream in streams {
        let split = split(stream, &prefix);
        if split.violated {
            return None;
        }
        if !split.remainder.is_empty() {
            partial_streams += 1;
            remainder_bytes += split.remainder.len();
        }
        for range in &split.messages {
            starts.push((*stream, range.start));
            min_total = min_total.min(range.len());
        }
        messages += split.messages.len();
        boundaries.push(split.messages);
    }
    Some(Fit {
        prefix,
        starts,
        boundaries,
        messages,
        partial_streams,
        remainder_bytes,
        min_total,
    })
}

/// Propõe um prefixo de tamanho para o grupo de fluxos, ou `None` sem evidência suficiente.
pub(crate) fn detect(streams: &[&[u8]]) -> Option<Decision> {
    let total: usize = streams.iter().map(|stream| stream.len()).sum();
    let printable: usize = streams
        .iter()
        .flat_map(|stream| stream.iter())
        .filter(|b| is_printable(**b))
        .count();
    let text_flow = printable as f32 >= MIN_TEXT_SHARE * total as f32;
    let mut valid: Vec<(Fit, Regularity)> = Vec::new();
    for prefix in candidates() {
        let Some(fit) = fit(streams, prefix) else {
            continue;
        };
        if fit.messages < MIN_MESSAGES || fit.remainder_bytes as f32 > MAX_REMAINDER_SHARE * total as f32 {
            continue;
        }
        let lengths_vary = {
            let mut totals = fit.boundaries.iter().flat_map(|ranges| ranges.iter().map(Range::len));
            let first = totals.next();
            totals.any(|total| Some(total) != first)
        };
        if !lengths_vary {
            continue;
        }
        // O varint ocupa de 1 a 4 bytes: todos ficam fora da checagem de regularidade.
        let skipped = match prefix.encoding {
            LengthEncoding::Fixed { .. } => field_width(&prefix),
            LengthEncoding::Varint => MAX_VARINT_BYTES,
        };
        if text_flow && field_reads_as_text(&fit, &prefix) {
            continue;
        }
        let skip = prefix.offset..prefix.offset + skipped;
        let window = 0..HEADER_WINDOW.min(fit.min_total);
        let Some(regularity) = header_regularity(&fit.starts, window, skip) else {
            continue;
        };
        if regularity.is_stable() {
            valid.push((fit, regularity));
        }
    }
    // Entre leituras válidas vale a que fecha melhor os fluxos: um tamanho errado deixa mensagens "incompletas" no
    // fim. A ordenação é estável, então a ordem dos candidatos desempata.
    // Em empate de fronteiras vale o campo mais largo (o mais estreito pode só ler os bytes baixos do mesmo valor).
    valid.sort_by_key(|(fit, _)| {
        (
            fit.remainder_bytes,
            fit.partial_streams,
            Reverse(field_width(&fit.prefix)),
        )
    });
    let (fit, regularity) = valid.first()?;
    let score = (fit.remainder_bytes, fit.partial_streams);
    let equivalents = valid[1..]
        .iter()
        .filter(|(other, _)| other.boundaries == fit.boundaries)
        .count();
    let alternatives = valid[1..]
        .iter()
        .filter(|(other, _)| {
            other.boundaries != fit.boundaries && (other.remainder_bytes, other.partial_streams) == score
        })
        .count();
    let mut confidence = confidence_from_count(fit.messages);
    let mut evidence = vec![
        describe(&fit.prefix),
        format!(
            "{} messages parsed with no violation across {} flow(s)",
            fit.messages,
            streams.len()
        ),
        format!(
            "header byte {} takes {} distinct value(s) in {} messages",
            regularity.position, regularity.distinct, regularity.seen
        ),
    ];
    if fit.partial_streams > 0 {
        confidence *= 0.9;
        evidence.push(format!(
            "{} flow(s) end inside a message (capture cut)",
            fit.partial_streams
        ));
    }
    if equivalents > 0 {
        evidence.push(format!(
            "{equivalents} equivalent reading(s) give the same boundaries (the field may include constant zero bytes); the widest was kept"
        ));
    }
    if alternatives > 0 {
        confidence *= 0.85;
        evidence.push(format!(
            "{alternatives} other length prefix(es) fit with different message boundaries"
        ));
    }
    Some(Decision {
        framing: Framing::LengthPrefix(fit.prefix),
        confidence,
        evidence,
    })
}

fn describe(prefix: &LengthPrefix) -> String {
    let encoding = match prefix.encoding {
        LengthEncoding::Fixed { width, endianness } => format!("{width}-byte {endianness:?}-endian"),
        LengthEncoding::Varint => "varint".to_string(),
    };
    let counts = match prefix.counts {
        LengthCounts::BytesAfterField => "the bytes after the field",
        LengthCounts::WholeMessage => "the whole message",
    };
    format!("{encoding} length field at offset {} counting {counts}", prefix.offset)
}
