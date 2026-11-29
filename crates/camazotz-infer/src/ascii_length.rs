//! Detector de tamanho em dígitos ASCII decimais de largura fixa (por exemplo `00042`), em posição fixa ou logo
//! depois de um separador, contando o corpo (e, com `trailer`, o que vem depois dele é constante).

use std::cmp::Reverse;
use std::ops::Range;

use crate::framing::{
    AsciiLength, Decision, Framing, LengthAnchor, MAX_MESSAGE_BYTES, MAX_REMAINDER_SHARE, MIN_MESSAGES, Regularity,
    Split, confidence_from_count, header_regularity,
};

/// Posição fixa mais distante do início da mensagem em que se procura o campo.
const MAX_FIXED_OFFSET: usize = 32;
/// Quantos bytes do início da mensagem se varrem atrás do separador; sem ele, o enquadramento não vale.
const MAX_SEPARATOR_SCAN: usize = 64;
/// Quantos bytes do início da mensagem se varrem atrás do token de dígitos (`DigitToken`): o cabeçalho antes dele
/// tem campos de largura variável e pode passar de `MAX_SEPARATOR_SCAN`.
const MAX_TOKEN_SCAN: usize = 512;
/// Maior número de separadores que o campo pode ter antes de si.
const MAX_SEPARATOR_COUNT: usize = 8;
/// Menor largura testada: com 1 ou 2 dígitos qualquer texto com números fecha por acaso.
const MIN_DIGITS: u8 = 3;
/// Larguras testadas; nove dígitos cabem em `usize` e passam de qualquer mensagem que `MAX_MESSAGE_BYTES` aceita.
const MAX_DIGITS: u8 = 9;
/// Bytes constantes depois do corpo (terminador, por exemplo) que o tamanho não conta.
const MAX_TRAILER: usize = 32;
/// Quantos bytes do início da mensagem entram na checagem de regularidade.
const HEADER_WINDOW: usize = 16;

/// Onde o campo começa na mensagem que começa em `start`. `None` se os bytes ainda não estão no fluxo;
/// `Some(Err(()))` se o separador não aparece onde deveria.
fn field_start(data: &[u8], start: usize, length: &AsciiLength) -> Option<Result<usize, ()>> {
    match length.anchor {
        LengthAnchor::Fixed { offset } => Some(Ok(start + offset)),
        LengthAnchor::AfterSeparator { byte, count } => {
            let window_end = (start + MAX_SEPARATOR_SCAN).min(data.len());
            let mut seen = 0;
            for (position, found) in data.iter().enumerate().take(window_end).skip(start) {
                if *found == byte {
                    seen += 1;
                    if seen == count {
                        return Some(Ok(position + 1));
                    }
                }
            }
            // Janela completa sem o separador: o cabeçalho não é o esperado. Janela cortada pelo fim: falta dado.
            if start + MAX_SEPARATOR_SCAN <= data.len() {
                Some(Err(()))
            } else {
                None
            }
        }
        LengthAnchor::DigitToken { byte } => digit_token_start(data, start, byte, usize::from(length.digits)),
    }
}

/// Início do primeiro token de exatamente `digits` dígitos logo depois de `byte`, dentro de `MAX_TOKEN_SCAN` bytes.
/// O token não pode ser seguido de outro dígito: um número mais longo é outro campo.
fn digit_token_start(data: &[u8], start: usize, byte: u8, digits: usize) -> Option<Result<usize, ()>> {
    let window_end = (start + MAX_TOKEN_SCAN).min(data.len());
    for position in start + 1..window_end {
        if data[position - 1] != byte || !data[position].is_ascii_digit() {
            continue;
        }
        let token_end = position + digits;
        let Some(token) = data.get(position..=token_end) else {
            // O token alcança o fim do fluxo: ainda faltam bytes para decidir.
            return None;
        };
        let (field, after) = token.split_at(digits);
        if field.iter().all(u8::is_ascii_digit) && !after[0].is_ascii_digit() {
            return Some(Ok(position));
        }
    }
    if start + MAX_TOKEN_SCAN <= data.len() {
        Some(Err(()))
    } else {
        None
    }
}

/// Valor do campo e fim dele; `None` se faltam bytes, `Some(Err(()))` se não são dígitos.
fn read_field(data: &[u8], start: usize, length: &AsciiLength) -> Option<Result<(usize, usize), ()>> {
    let field_start = match field_start(data, start, length)? {
        Ok(position) => position,
        Err(()) => return Some(Err(())),
    };
    let field_end = field_start + usize::from(length.digits);
    let field = data.get(field_start..field_end)?;
    let mut value = 0usize;
    for byte in field {
        if !byte.is_ascii_digit() {
            return Some(Err(()));
        }
        value = value * 10 + usize::from(byte - b'0');
    }
    Some(Ok((value, field_end)))
}

/// Aplica o tamanho em dígitos ASCII ao fluxo, a partir do byte 0.
pub(crate) fn split(data: &[u8], length: &AsciiLength) -> Split {
    let mut messages = Vec::new();
    let mut position = 0;
    while position < data.len() {
        let Some(field) = read_field(data, position, length) else {
            break;
        };
        let Ok((value, field_end)) = field else {
            return Split::finish(messages, position, data.len(), true);
        };
        let total = (field_end - position)
            .saturating_add(value)
            .saturating_add(length.trailer);
        if total > MAX_MESSAGE_BYTES {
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

/// Separadores possíveis: bytes que não são letra nem dígito nos primeiros bytes do primeiro fluxo.
fn separator_bytes(streams: &[&[u8]], scan: usize) -> Vec<(u8, usize)> {
    let Some(first) = streams.iter().find(|stream| !stream.is_empty()) else {
        return Vec::new();
    };
    let mut counts = [0usize; 256];
    for byte in first.iter().take(scan) {
        if !byte.is_ascii_alphanumeric() {
            counts[usize::from(*byte)] += 1;
        }
    }
    (0..=255u8)
        .map(|byte| (byte, counts[usize::from(byte)].min(MAX_SEPARATOR_COUNT)))
        .filter(|(_, count)| *count > 0)
        .collect()
}

fn candidates(streams: &[&[u8]]) -> Vec<AsciiLength> {
    let mut anchors: Vec<LengthAnchor> = (0..=MAX_FIXED_OFFSET)
        .map(|offset| LengthAnchor::Fixed { offset })
        .collect();
    for (byte, occurrences) in separator_bytes(streams, MAX_SEPARATOR_SCAN) {
        anchors.extend((1..=occurrences).map(|count| LengthAnchor::AfterSeparator { byte, count }));
    }
    anchors.extend(
        separator_bytes(streams, MAX_TOKEN_SCAN)
            .into_iter()
            .map(|(byte, _)| LengthAnchor::DigitToken { byte }),
    );
    let mut all = Vec::new();
    for anchor in anchors {
        for digits in MIN_DIGITS..=MAX_DIGITS {
            for trailer in 0..=MAX_TRAILER {
                all.push(AsciiLength {
                    anchor,
                    digits,
                    trailer,
                });
            }
        }
    }
    all
}

struct Fit<'a> {
    length: AsciiLength,
    starts: Vec<(&'a [u8], usize)>,
    boundaries: Vec<Vec<Range<usize>>>,
    messages: usize,
    partial_streams: usize,
    remainder_bytes: usize,
    min_total: usize,
}

fn fit<'a>(streams: &[&'a [u8]], length: AsciiLength) -> Option<Fit<'a>> {
    let mut fit = Fit {
        length,
        starts: Vec::new(),
        boundaries: Vec::new(),
        messages: 0,
        partial_streams: 0,
        remainder_bytes: 0,
        min_total: usize::MAX,
    };
    for stream in streams {
        let parts = split(stream, &length);
        if parts.violated {
            return None;
        }
        if !parts.remainder.is_empty() {
            fit.partial_streams += 1;
            fit.remainder_bytes += parts.remainder.len();
        }
        for range in &parts.messages {
            fit.starts.push((*stream, range.start));
            fit.min_total = fit.min_total.min(range.len());
        }
        fit.messages += parts.messages.len();
        fit.boundaries.push(parts.messages);
    }
    Some(fit)
}

/// Quantos bytes o campo ocupa na mensagem que começa em `start`, para tirá-lo da checagem de regularidade.
fn field_span(data: &[u8], start: usize, length: &AsciiLength) -> Option<Range<usize>> {
    let Ok(field_start) = field_start(data, start, length)? else {
        return None;
    };
    Some(field_start - start..field_start - start + usize::from(length.digits))
}

/// O primeiro byte das mensagens muda entre elas (mais de um valor).
fn starts_vary(fit: &Fit) -> bool {
    let mut seen = [false; 256];
    for (data, start) in &fit.starts {
        seen[usize::from(data[*start])] = true;
    }
    seen.iter().filter(|present| **present).count() > 1
}

/// Propõe um tamanho em dígitos ASCII para o grupo de fluxos, ou `None` sem evidência suficiente.
pub(crate) fn detect(streams: &[&[u8]]) -> Option<Decision> {
    let total: usize = streams.iter().map(|stream| stream.len()).sum();
    let mut valid: Vec<(Fit, Regularity)> = Vec::new();
    for length in candidates(streams) {
        let Some(fit) = fit(streams, length) else {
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
        // Com separador, o campo muda de posição entre mensagens; a primeira dá a faixa que sai da checagem.
        let (first_data, first_start) = fit.starts[0];
        let Some(skip) = field_span(first_data, first_start, &length) else {
            continue;
        };
        let window = 0..HEADER_WINDOW.min(fit.min_total);
        let Some(regularity) = header_regularity(&fit.starts, window, skip) else {
            continue;
        };
        if regularity.is_stable() {
            valid.push((fit, regularity));
        }
    }
    // Fecha melhor quem deixa menos bytes soltos; em empate de fronteiras vale a posição fixa (mais simples) e o
    // campo mais largo (o mais estreito pode ler só os dígitos baixos do mesmo valor).
    // Antes disso, a leitura cujas mensagens começam sempre igual: um corte deslocado por uma constante também fecha
    // sem violação, mas começa no meio da mensagem anterior.
    valid.sort_by_key(|(fit, _)| {
        (
            starts_vary(fit),
            fit.remainder_bytes,
            fit.partial_streams,
            anchor_rank(&fit.length.anchor),
            Reverse(fit.length.digits),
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
        describe(&fit.length),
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
            "{equivalents} equivalent reading(s) give the same boundaries (other anchor or width); the simplest was kept"
        ));
    }
    if alternatives > 0 {
        confidence *= 0.85;
        evidence.push(format!(
            "{alternatives} other ASCII length field(s) fit with different message boundaries"
        ));
    }
    Some(Decision {
        framing: Framing::AsciiLength(fit.length),
        confidence,
        evidence,
    })
}

/// Âncora mais simples primeiro: posição fixa, depois a contagem de separadores, depois o token de dígitos.
fn anchor_rank(anchor: &LengthAnchor) -> u8 {
    match anchor {
        LengthAnchor::Fixed { .. } => 0,
        LengthAnchor::AfterSeparator { .. } => 1,
        LengthAnchor::DigitToken { .. } => 2,
    }
}

fn describe(length: &AsciiLength) -> String {
    let anchor = match length.anchor {
        LengthAnchor::Fixed { offset } => format!("at offset {offset}"),
        LengthAnchor::AfterSeparator { byte, count } => format!("after separator 0x{byte:02x} number {count}"),
        LengthAnchor::DigitToken { byte } => format!("as the first digit token after separator 0x{byte:02x}"),
    };
    let counts = if length.trailer == 0 {
        "the bytes after the field".to_string()
    } else {
        format!(
            "the bytes after the field, except the last {} (constant trailer)",
            length.trailer
        )
    };
    format!(
        "{}-digit ASCII decimal length field {anchor} counting {counts}",
        length.digits
    )
}
