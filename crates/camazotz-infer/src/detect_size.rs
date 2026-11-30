//! Detector de tamanho: o valor do campo bate com o comprimento da mensagem ou de um trecho dela.
//!
//! Testa `valor * escala + delta == comprimento` para três trechos: a mensagem inteira, o que vem depois do campo e o
//! campo seguinte. Só aceita se a regra vale em todas as amostras e o comprimento varia entre elas: com comprimento
//! constante o campo também seria constante, e a relação não se distingue do acaso.

use camazotz_spec::SemanticClass;

use crate::detect::{
    Candidate, DetectedRule, FieldSamples, MAX_NUMERIC_WIDTH, Sample, SizeRule, SizeSpan, is_decimal_text,
};
use crate::framing::confidence_from_count;

/// Escalas testadas: comprimento em bytes, em palavras de 2 e de 4 bytes.
const SCALES: [u64; 3] = [1, 2, 4];

/// Maior diferença constante aceita (cabeçalho que o campo não conta).
const MAX_DELTA: i64 = 16;

/// Maior diferença aceita quando o campo é decimal em texto: o tamanho de um corpo textual deixa separadores, data e
/// hora depois dele, e a coincidência com o comprimento exato continua improvável.
const MAX_DELTA_DECIMAL_TEXT: i64 = 64;

/// Mínimo de amostras para a regra valer como evidência.
const MIN_SAMPLES: usize = 4;

/// Mínimo de comprimentos distintos entre as amostras.
const MIN_DISTINCT_SPANS: usize = 2;

/// Fator da confiança quando só há dois comprimentos distintos.
const FEW_SPANS_FACTOR: f32 = 0.7;

/// Fator da confiança quando a regra tem escala diferente de 1 ou delta fora de 0 (mais graus de liberdade).
const FREEDOM_FACTOR: f32 = 0.9;

fn span_length(span: SizeSpan, sample: &Sample<'_>) -> Option<usize> {
    match span {
        SizeSpan::WholeMessage => Some(sample.message_len),
        SizeSpan::AfterField => sample.message_len.checked_sub(sample.end),
        SizeSpan::NextField => sample.next_len,
    }
}

fn describe(span: SizeSpan) -> &'static str {
    match span {
        SizeSpan::WholeMessage => "the whole message",
        SizeSpan::AfterField => "the bytes after the field",
        SizeSpan::NextField => "the next field",
    }
}

pub(crate) fn detect(field: &FieldSamples<'_>) -> Option<Candidate> {
    if field.variable || field.width > MAX_NUMERIC_WIDTH || field.samples.len() < MIN_SAMPLES {
        return None;
    }
    let values = field.values()?;
    let max_delta = if field.samples.iter().all(|sample| is_decimal_text(sample.bytes)) {
        MAX_DELTA_DECIMAL_TEXT
    } else {
        MAX_DELTA
    };
    for span in [SizeSpan::AfterField, SizeSpan::WholeMessage, SizeSpan::NextField] {
        let lengths: Option<Vec<usize>> = field.samples.iter().map(|sample| span_length(span, sample)).collect();
        let Some(lengths) = lengths else { continue };
        let mut distinct = lengths.clone();
        distinct.sort_unstable();
        distinct.dedup();
        if distinct.len() < MIN_DISTINCT_SPANS {
            continue;
        }
        for scale in SCALES {
            let Some(delta) = constant_delta(&values, &lengths, scale, max_delta) else {
                continue;
            };
            let mut confidence = confidence_from_count(field.samples.len());
            let mut evidence = vec![format!(
                "value * {scale} {} {} equals the length of {} in all {} message(s), {} distinct length(s)",
                if delta < 0 { "-" } else { "+" },
                delta.unsigned_abs(),
                describe(span),
                field.samples.len(),
                distinct.len()
            )];
            if distinct.len() == MIN_DISTINCT_SPANS {
                confidence *= FEW_SPANS_FACTOR;
                evidence.push("only two distinct lengths seen".to_string());
            }
            if scale != 1 || delta != 0 {
                confidence *= FREEDOM_FACTOR;
            }
            return Some(Candidate {
                semantics: SemanticClass::Size,
                confidence,
                evidence,
                messages: field.evidence_messages(),
                rule: Some(DetectedRule::Size(SizeRule { span, scale, delta })),
                weak: false,
            });
        }
    }
    None
}

/// A diferença `comprimento - valor * escala`, se for a mesma em todas as amostras e pequena.
fn constant_delta(values: &[u64], lengths: &[usize], scale: u64, max_delta: i64) -> Option<i64> {
    let mut found: Option<i64> = None;
    for (value, length) in values.iter().zip(lengths) {
        let scaled = i128::from(*value) * i128::from(scale);
        let delta = i64::try_from(*length as i128 - scaled).ok()?;
        if delta.abs() > max_delta || found.is_some_and(|previous| previous != delta) {
            return None;
        }
        found = Some(delta);
    }
    found
}

/// Última posição, em bytes desde o início da mensagem, onde se procura o comprimento de um texto.
const MAX_PREFIX_OFFSET: usize = 16;
/// Mensagens em que o texto tem de caber, no mínimo, e parcela delas.
const MIN_PREFIXED_MESSAGES: usize = 8;
const MIN_PREFIXED_SHARE: f64 = 0.8;
/// Só comprimento de 2 bytes: com 1 byte, rótulos encadeados e blocos TLV casam por acaso e a spec fica pior.
pub(crate) const PREFIX_WIDTH: usize = 2;

/// Um campo de comprimento seguido do texto que ele mede.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct PrefixedText {
    /// Posição do campo de comprimento (big-endian, [`PREFIX_WIDTH`] bytes); o texto começa logo depois.
    pub offset: usize,
    /// Posição na lista e comprimento do texto das mensagens que comportam a leitura.
    pub fitting: Vec<(usize, usize)>,
}

pub(crate) fn is_printable(byte: u8) -> bool {
    (0x20..=0x7e).contains(&byte)
}

/// O texto imprimível que o comprimento de `width` bytes em `offset` mede, se couber na mensagem.
fn text_length(message: &[u8], offset: usize, width: usize) -> Option<usize> {
    let length = message
        .get(offset..offset + width)?
        .iter()
        .fold(0, |value, byte| (value << 8) | usize::from(*byte));
    let start = offset + width;
    let text = message.get(start..start.checked_add(length)?)?;
    (length > 0 && text.iter().all(|byte| is_printable(*byte))).then_some(length)
}

/// Procura, a partir de `first`, o primeiro comprimento seguido de um texto imprimível que ele mede. Para não tomar
/// por comprimento um byte qualquer no meio de um texto, o texto tem de acabar de fato ali (fim da mensagem ou byte
/// não imprimível) em ao menos metade das mensagens, e o comprimento tem de variar. Se depois dele vem outro texto
/// prefixado na maioria delas, é uma cadeia de rótulos, que um campo só não descreve.
pub(crate) fn find_prefixed_text(messages: &[&[u8]], first: usize) -> Option<PrefixedText> {
    (first..=MAX_PREFIX_OFFSET).find_map(|offset| prefixed_at(messages, offset))
}

fn prefixed_at(messages: &[&[u8]], offset: usize) -> Option<PrefixedText> {
    let fitting: Vec<(usize, usize)> = messages
        .iter()
        .enumerate()
        .filter_map(|(index, message)| Some((index, text_length(message, offset, PREFIX_WIDTH)?)))
        .collect();
    if fitting.len() < MIN_PREFIXED_MESSAGES
        || (fitting.len() as f64) < messages.len() as f64 * MIN_PREFIXED_SHARE
        || fitting.iter().all(|(_, length)| *length == fitting[0].1)
    {
        return None;
    }
    let after = |(index, length): &(usize, usize)| (messages[*index], offset + PREFIX_WIDTH + length);
    let ended = fitting
        .iter()
        .map(after)
        .filter(|(message, end)| message.get(*end).is_none_or(|byte| !is_printable(*byte)))
        .count();
    let chained = fitting
        .iter()
        .map(after)
        .filter(|(message, end)| text_length(message, *end, 1).is_some())
        .count();
    (ended * 2 >= fitting.len() && chained * 2 < fitting.len()).then_some(PrefixedText { offset, fitting })
}

#[cfg(test)]
mod tests {
    fn published(topic: &str, tail: &[u8]) -> Vec<u8> {
        let mut message = vec![0x32, 0x00];
        message.extend((topic.len() as u16).to_be_bytes());
        message.extend(topic.as_bytes());
        message.extend(tail);
        message
    }

    fn find(messages: &[Vec<u8>]) -> Option<super::PrefixedText> {
        let slices: Vec<&[u8]> = messages.iter().map(Vec::as_slice).collect();
        super::find_prefixed_text(&slices, 2)
    }

    #[test]
    fn a_length_followed_by_its_text_is_found() {
        let messages: Vec<Vec<u8>> = (1..=10).map(|n| published(&"t".repeat(n), &[0x00, n as u8])).collect();
        let found = find(&messages).expect("prefixed text");
        assert_eq!((found.offset, found.fitting.len()), (2, 10));
        assert_eq!(found.fitting[2], (2, 3));
    }

    #[test]
    fn a_chain_of_labels_is_not_a_prefixed_text() {
        let messages: Vec<Vec<u8>> = (1..=10).map(|n| published(&"t".repeat(n), b"\x03com\x00")).collect();
        assert_eq!(find(&messages), None);
    }

    #[test]
    fn a_length_that_never_varies_is_not_a_prefix() {
        let messages: Vec<Vec<u8>> = (0..10).map(|n| published("same", &[0x00, n])).collect();
        assert_eq!(find(&messages), None);
    }

    #[test]
    fn too_few_messages_are_not_evidence() {
        let messages: Vec<Vec<u8>> = (1..=7).map(|n| published(&"t".repeat(n), &[0x00])).collect();
        assert_eq!(find(&messages), None);
    }

    use camazotz_spec::Endianness;

    use super::*;
    use crate::detect::testing::{build, noise, numeric};

    fn lengths_and_values(count: usize, delta: i64, scale: u64) -> Vec<(u64, usize)> {
        // Mensagens de 10 a 10 + count - 1 bytes; o campo fica no início, com 2 bytes.
        (0..count)
            .map(|index| {
                let total = 10 + index * 2;
                let span = (total - 2) as i64 - delta;
                ((span as u64) / scale, total)
            })
            .collect()
    }

    #[test]
    fn given_a_value_equal_to_the_bytes_after_the_field_when_detecting_then_the_field_is_a_size() {
        let (bytes, lens) = numeric(2, Endianness::Big, &lengths_and_values(12, 0, 1));
        let field = build(&bytes, &lens, &[0; 12], Endianness::Big);
        let found = detect(&field).expect("tamanho");
        assert_eq!(found.semantics, SemanticClass::Size);
        assert_eq!(
            found.rule,
            Some(DetectedRule::Size(SizeRule {
                span: SizeSpan::AfterField,
                scale: 1,
                delta: 0
            }))
        );
        assert!(found.confidence > 0.8);
    }

    #[test]
    fn given_a_value_with_a_constant_offset_when_detecting_then_the_delta_is_recorded() {
        let (bytes, lens) = numeric(2, Endianness::Little, &lengths_and_values(12, 3, 1));
        let field = build(&bytes, &lens, &[0; 12], Endianness::Little);
        let found = detect(&field).expect("tamanho");
        let Some(DetectedRule::Size(rule)) = found.rule else {
            panic!("regra de tamanho esperada");
        };
        assert_eq!((rule.scale, rule.delta), (1, 3));
    }

    #[test]
    fn given_a_value_in_words_when_detecting_then_the_scale_is_recorded() {
        let values: Vec<(u64, usize)> = (0..12).map(|index| ((index + 3) as u64, 2 + (index + 3) * 2)).collect();
        let (bytes, lens) = numeric(2, Endianness::Big, &values);
        let field = build(&bytes, &lens, &[0; 12], Endianness::Big);
        let found = detect(&field).expect("tamanho");
        let Some(DetectedRule::Size(rule)) = found.rule else {
            panic!("regra de tamanho esperada");
        };
        assert_eq!((rule.span, rule.scale), (SizeSpan::AfterField, 2));
    }

    #[test]
    fn given_random_values_and_varying_lengths_when_detecting_then_the_field_is_not_a_size() {
        let mut next = noise(11);
        let values: Vec<(u64, usize)> = (0..40).map(|index| (u64::from(next()), 8 + index % 7)).collect();
        let (bytes, lens) = numeric(2, Endianness::Big, &values);
        let field = build(&bytes, &lens, &[0; 40], Endianness::Big);
        assert!(detect(&field).is_none());
    }

    #[test]
    fn given_a_constant_length_when_detecting_then_the_field_is_not_a_size() {
        let (bytes, lens) = numeric(2, Endianness::Big, &[(6, 8); 12]);
        let field = build(&bytes, &lens, &[0; 12], Endianness::Big);
        assert!(detect(&field).is_none());
    }
}
