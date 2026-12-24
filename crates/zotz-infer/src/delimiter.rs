//! Detector de delimitador: sequências de terminador comuns em protocolos de texto e de registros.

use std::ops::Range;

use crate::framing::{
    Decision, Framing, MAX_REMAINDER_SHARE, MIN_MESSAGES, Split, confidence_from_count, header_regularity, is_printable,
};

/// Terminadores testados, do mais longo para o mais curto: com `\r\n` presente, `\n` sozinho dá as mesmas
/// fronteiras e perde o desempate.
const COMMON_DELIMITERS: [&[u8]; 4] = [b"\r\n", b"\n", b"\r", b"\0"];
/// Fração máxima de mensagens vazias (só o delimitador): o byte zero de um cabeçalho binário gera muitas.
const MAX_EMPTY_SHARE: f32 = 0.1;
/// Fração mínima das mensagens cujo corpo é inteiro imprimível para tratar o conteúdo como texto. Contar bytes não
/// serve: um cabeçalho binário curto some no meio de textos longos.
const MIN_PRINTABLE_MESSAGES: f32 = 0.9;
/// Desconto da confiança quando o delimitador só se sustenta pela regularidade do início das mensagens: um byte
/// comum (como o zero) separa qualquer coisa, então a prova é mais fraca que a de texto.
const BINARY_DELIMITER_FACTOR: f32 = 0.8;
/// Bytes do início de cada mensagem usados na checagem de regularidade.
const HEADER_WINDOW: usize = 4;

/// Parte o fluxo depois de cada ocorrência de `delimiter`; o delimitador fica na mensagem.
pub(crate) fn split(data: &[u8], delimiter: &[u8]) -> Split {
    let mut messages = Vec::new();
    let mut start = 0;
    let mut position = 0;
    while !delimiter.is_empty() && position + delimiter.len() <= data.len() {
        if &data[position..position + delimiter.len()] == delimiter {
            position += delimiter.len();
            messages.push(start..position);
            start = position;
        } else {
            position += 1;
        }
    }
    Split::finish(messages, start, data.len(), false)
}

/// Desconto da confiança de um par início/fim: ele prova só a regularidade do corte, não uma estrutura.
const PAIRED_DELIMITER_FACTOR: f32 = 0.8;
/// Fração mínima das mensagens que começam com o mesmo byte para um byte qualquer valer como delimitador de fim.
const MIN_START_SHARE: f32 = 0.95;
/// Abaixo desta fração de início em comum, um delimitador comum perde para um par início/fim bem sustentado.
const WEAK_START_SHARE: f32 = 0.5;
/// Quantas vezes, por mensagem, o byte de início pode aparecer no fluxo (o início de cada mensagem já conta uma).
const MAX_START_REPEAT: f32 = 1.1;
/// Tamanho mínimo (mediana) de mensagem de um par início/fim: início, ao menos um byte de conteúdo e fim.
const MIN_PAIRED_MEDIAN: usize = 3;

/// Fração das mensagens que começam com o byte mais comum e esse byte.
fn start_profile(streams: &[&[u8]], splits: &[Split]) -> Option<(u8, f32)> {
    let mut counts = [0usize; 256];
    let mut messages = 0usize;
    for (stream, split) in streams.iter().zip(splits) {
        for range in &split.messages {
            counts[usize::from(stream[range.start])] += 1;
            messages += 1;
        }
    }
    let (byte, top) = counts.iter().enumerate().max_by_key(|(_, count)| **count)?;
    (messages > 0).then(|| (u8::try_from(byte).unwrap_or(0), *top as f32 / messages as f32))
}

/// Uma proposta de delimitador com a qualidade do corte, para a competição entre elas.
struct Proposal {
    decision: Decision,
    start_share: f32,
    paired: bool,
}

/// Bytes que podem fechar mensagens que começam todas com o mesmo byte: depois de quase toda ocorrência vem o mesmo
/// byte, o que descarta de graça a maioria dos 256 candidatos.
fn paired_end_bytes(streams: &[&[u8]]) -> Vec<u8> {
    let mut after = vec![0u32; 256 * 256];
    let mut totals = [0u32; 256];
    for stream in streams {
        for pair in stream.windows(2) {
            after[usize::from(pair[0]) * 256 + usize::from(pair[1])] += 1;
            totals[usize::from(pair[0])] += 1;
        }
    }
    (0..=255u8)
        .filter(|byte| !byte.is_ascii_alphanumeric())
        .filter(|byte| !COMMON_DELIMITERS.iter().any(|common| *common == [*byte]))
        .filter(|byte| {
            let total = totals[usize::from(*byte)];
            let top = after[usize::from(*byte) * 256..][..256]
                .iter()
                .max()
                .copied()
                .unwrap_or(0);
            total as usize >= MIN_MESSAGES.saturating_sub(1) && top as f32 >= MIN_START_SHARE * total as f32
        })
        .collect()
}

/// Delimitador de fim de um par início/fim: mensagens que começam todas com o mesmo byte e terminam em `end`.
fn detect_paired(streams: &[&[u8]], end: u8, total: usize) -> Option<Proposal> {
    let delimiter = [end];
    let splits: Vec<Split> = streams.iter().map(|stream| split(stream, &delimiter)).collect();
    let messages: usize = splits.iter().map(|split| split.messages.len()).sum();
    let remainder: usize = splits.iter().map(|split| split.remainder.len()).sum();
    if messages < MIN_MESSAGES || remainder as f32 / total as f32 > MAX_REMAINDER_SHARE {
        return None;
    }
    let (start_byte, start_share) = start_profile(streams, &splits)?;
    // Letra ou dígito no papel de marcador é texto comum que coincidiu; marcadores reais são bytes de controle ou símbolos.
    if start_byte == end || start_byte.is_ascii_alphanumeric() || start_share < MIN_START_SHARE {
        return None;
    }
    // Um marcador de início não aparece no meio das mensagens: um byte que se repete por dentro (um valor comum
    // como o zero) só coincide em começar os pedaços, e não marca nada.
    let inside: usize = streams
        .iter()
        .map(|stream| stream.iter().filter(|byte| **byte == start_byte).count())
        .sum();
    if inside as f32 > messages as f32 * MAX_START_REPEAT {
        return None;
    }
    let mut sizes: Vec<usize> = splits
        .iter()
        .flat_map(|split| split.messages.iter().map(Range::len))
        .collect();
    sizes.sort_unstable();
    if sizes[sizes.len() / 2] < MIN_PAIRED_MEDIAN {
        return None;
    }
    // Um par de bytes coincide com o magic de um quadro binário (o fim de um é o início do outro): uma leitura
    // estrutural que fecha as mesmas mensagens (tamanho) tem de poder vencer.
    let mut confidence = confidence_from_count(messages) * PAIRED_DELIMITER_FACTOR;
    let mut evidence = vec![
        format!("delimiter {} ends {messages} messages", show(&delimiter)),
        format!(
            "{:.0}% of the messages start with byte {start_byte:02x} and end with byte {end:02x}",
            start_share * 100.0
        ),
    ];
    if remainder > 0 {
        confidence *= 0.9;
        evidence.push(format!("{remainder} byte(s) after the last delimiter (capture cut)"));
    }
    Some(Proposal {
        decision: Decision {
            framing: Framing::Delimiter {
                delimiter: delimiter.to_vec(),
            },
            confidence,
            evidence,
        },
        start_share,
        paired: true,
    })
}

/// Propõe um delimitador para o grupo de fluxos, ou `None` sem evidência suficiente.
///
/// Os terminadores comuns competem com os pares início/fim. Um separador interno frequente (o zero entre campos de
/// um cabeçalho) corta em mais pedaços e ganharia pela contagem; por isso, havendo um par bem sustentado, o
/// delimitador comum cujas mensagens não começam do mesmo jeito sai da disputa, com o motivo na evidência.
pub(crate) fn detect(streams: &[&[u8]]) -> Option<Decision> {
    let total: usize = streams.iter().map(|stream| stream.len()).sum();
    let mut proposals: Vec<Proposal> = detect_common(streams, total);
    proposals.extend(
        paired_end_bytes(streams)
            .into_iter()
            .filter_map(|end| detect_paired(streams, end, total)),
    );
    let mut dropped = Vec::new();
    if proposals.iter().any(|proposal| proposal.paired) {
        proposals.retain(|proposal| {
            let weak = !proposal.paired && proposal.start_share < WEAK_START_SHARE;
            if weak && let Framing::Delimiter { delimiter } = &proposal.decision.framing {
                dropped.push(format!(
                    "delimiter {} was set aside: only {:.0}% of its messages start alike (an internal separator)",
                    show(delimiter),
                    proposal.start_share * 100.0
                ));
            }
            !weak
        });
    }
    // Em empate fica a primeira (a ordem dos terminadores comuns decide: o mais longo antes).
    let mut best: Option<Proposal> = None;
    for proposal in proposals {
        if best
            .as_ref()
            .is_none_or(|current| proposal.decision.confidence > current.decision.confidence)
        {
            best = Some(proposal);
        }
    }
    let mut best = best?;
    best.decision.evidence.extend(dropped);
    Some(best.decision)
}

/// Terminadores comuns (`\r\n`, `\n`, `\r`, zero) que fecham o fluxo com evidência de texto ou de cabeçalho regular.
fn detect_common(streams: &[&[u8]], total: usize) -> Vec<Proposal> {
    let mut proposals = Vec::new();
    for delimiter in COMMON_DELIMITERS {
        let splits: Vec<Split> = streams.iter().map(|stream| split(stream, delimiter)).collect();
        let messages: usize = splits.iter().map(|split| split.messages.len()).sum();
        if messages < MIN_MESSAGES {
            continue;
        }
        let remainder: usize = splits.iter().map(|split| split.remainder.len()).sum();
        let empty = splits
            .iter()
            .flat_map(|split| &split.messages)
            .filter(|range| range.len() == delimiter.len())
            .count();
        if empty as f32 / messages as f32 > MAX_EMPTY_SHARE || remainder as f32 / total as f32 > MAX_REMAINDER_SHARE {
            continue;
        }
        let mut printable_messages = 0usize;
        let mut starts = Vec::new();
        for (stream, split) in streams.iter().zip(&splits) {
            for range in &split.messages {
                let body = &stream[range.start..range.end - delimiter.len()];
                if body.iter().all(|byte| is_printable(*byte)) {
                    printable_messages += 1;
                }
                starts.push((*stream, range.start));
            }
        }
        let printable_share = printable_messages as f32 / messages as f32;
        let regularity = header_regularity(&starts, 0..HEADER_WINDOW, 0..0).filter(|found| found.is_stable());
        let mut confidence = confidence_from_count(messages);
        let reason = if printable_share >= MIN_PRINTABLE_MESSAGES {
            format!(
                "{:.0}% of the messages are entirely printable text",
                printable_share * 100.0
            )
        } else if let Some(found) = regularity {
            confidence *= BINARY_DELIMITER_FACTOR;
            format!(
                "header byte {} takes {} distinct value(s) in {} messages",
                found.position, found.distinct, found.seen
            )
        } else {
            continue;
        };
        let mut evidence = vec![
            format!("delimiter {} ends {messages} messages", show(delimiter)),
            reason,
        ];
        if remainder > 0 {
            confidence *= 0.9;
            evidence.push(format!("{remainder} byte(s) after the last delimiter (capture cut)"));
        }
        let start_share = start_profile(streams, &splits).map_or(0.0, |(_, share)| share);
        proposals.push(Proposal {
            decision: Decision {
                framing: Framing::Delimiter {
                    delimiter: delimiter.to_vec(),
                },
                confidence,
                evidence,
            },
            start_share,
            paired: false,
        });
    }
    proposals
}

/// Mínimo de quadros para um par início/fim valer por cortar todos: com poucos, a coincidência ainda é plausível.
const MIN_FULL_PAIR_FRAMES: usize = 8;

/// `framing` é um delimitador de 1 byte que corta todos os quadros de todos os fluxos, todos começando com o mesmo
/// byte (diferente do delimitador) e terminando nele, sem bytes sobrando e sem o byte de início se repetir por dentro.
pub(crate) fn cuts_every_frame(streams: &[&[u8]], framing: &Framing) -> bool {
    let Framing::Delimiter { delimiter } = framing else {
        return false;
    };
    let [end] = delimiter[..] else {
        return false;
    };
    let mut start: Option<u8> = None;
    let mut frames = 0usize;
    for stream in streams {
        let parts = split(stream, delimiter);
        // Uma captura cortada deixa só um pedaço no fim; sobra maior que isso é corte errado.
        if parts.remainder.len() as f32 > MAX_REMAINDER_SHARE * stream.len() as f32 {
            return false;
        }
        for range in &parts.messages {
            let first = stream[range.start];
            if first == end || *start.get_or_insert(first) != first {
                return false;
            }
        }
        frames += parts.messages.len();
    }
    let Some(start_byte) = start else {
        return false;
    };
    let starts_inside: usize = streams
        .iter()
        .map(|stream| stream.iter().filter(|byte| **byte == start_byte).count())
        .sum();
    !start_byte.is_ascii_alphanumeric()
        && frames >= MIN_FULL_PAIR_FRAMES
        && starts_inside as f32 <= frames as f32 * MAX_START_REPEAT
}

fn show(delimiter: &[u8]) -> String {
    delimiter
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}
