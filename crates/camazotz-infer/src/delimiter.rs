//! Detector de delimitador: sequências de terminador comuns em protocolos de texto e de registros.

use crate::framing::{
    Decision, Framing, MAX_REMAINDER_SHARE, MIN_MESSAGES, Split, confidence_from_count, header_regularity,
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

fn is_printable(byte: u8) -> bool {
    matches!(byte, 0x20..=0x7E | b'\t' | b'\r' | b'\n')
}

/// Propõe um delimitador para o grupo de fluxos, ou `None` sem evidência suficiente.
pub(crate) fn detect(streams: &[&[u8]]) -> Option<Decision> {
    let total: usize = streams.iter().map(|stream| stream.len()).sum();
    let mut best: Option<Decision> = None;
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
        if best.as_ref().is_none_or(|current| confidence > current.confidence) {
            best = Some(Decision {
                framing: Framing::Delimiter {
                    delimiter: delimiter.to_vec(),
                },
                confidence,
                evidence,
            });
        }
    }
    best
}

fn show(delimiter: &[u8]) -> String {
    delimiter
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}
