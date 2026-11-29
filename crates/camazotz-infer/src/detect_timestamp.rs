//! Detector de timestamp textual: o campo é uma data ou hora em texto, num mesmo formato em todas as mensagens.
//!
//! Formatos: `dd/mm/aaaa`, `hh:mm:ss` e ISO 8601 com data e hora (`aaaa-mm-ddThh:mm:ss`, com frações e fuso
//! opcionais). Os números precisam estar em faixa (mês de 1 a 12, hora até 23...), o que separa a data de dígitos
//! quaisquer. O formato vai na regra.
//!
//! Timestamp binário (epoch em segundos ou milissegundos) fica de fora: ele precisa da hora de captura de cada
//! mensagem, que a etapa de fluxos ainda não entrega.

use camazotz_spec::{SemanticClass, TimestampFormat, TimestampRule};

use crate::detect::{Candidate, DetectedRule, FieldSamples};
use crate::framing::confidence_from_count;

/// Mínimo de amostras: a forma (data `dd/mm/aaaa`, hora `hh:mm:ss`, ISO 8601, com números em faixa) já basta; um tipo
/// visto uma vez não traz variação, e o simulador precisa do relógio atual, não do gravado.
const MIN_SAMPLES: usize = 1;

fn digits(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    bytes.iter().try_fold(0u32, |acc, byte| {
        acc.checked_mul(10)?.checked_add(u32::from(byte - b'0'))
    })
}

fn in_range(bytes: &[u8], low: u32, high: u32) -> bool {
    digits(bytes).is_some_and(|value| (low..=high).contains(&value))
}

fn is_date(text: &[u8]) -> bool {
    text.len() == 10
        && text[2] == b'/'
        && text[5] == b'/'
        && in_range(&text[0..2], 1, 31)
        && in_range(&text[3..5], 1, 12)
        && digits(&text[6..10]).is_some()
}

fn is_time(text: &[u8]) -> bool {
    text.len() == 8
        && text[2] == b':'
        && text[5] == b':'
        && in_range(&text[0..2], 0, 23)
        && in_range(&text[3..5], 0, 59)
        && in_range(&text[6..8], 0, 60)
}

/// Fuso opcional depois dos segundos: `Z` ou `+hh:mm`/`-hh:mm`.
fn is_zone(rest: &[u8]) -> bool {
    match rest {
        [] | [b'Z'] => true,
        [b'+' | b'-', hours @ .., b':', _, _] if hours.len() == 2 => {
            let minutes = &rest[4..];
            in_range(hours, 0, 23) && in_range(minutes, 0, 59)
        }
        _ => false,
    }
}

fn is_iso(text: &[u8]) -> bool {
    if text.len() < 19 || text[4] != b'-' || text[7] != b'-' || !matches!(text[10], b'T' | b' ') {
        return false;
    }
    let date_ok = digits(&text[0..4]).is_some() && in_range(&text[5..7], 1, 12) && in_range(&text[8..10], 1, 31);
    if !date_ok || !is_time(&text[11..19]) {
        return false;
    }
    let mut rest = &text[19..];
    if let [b'.', fraction @ ..] = rest {
        let length = fraction.iter().take_while(|byte| byte.is_ascii_digit()).count();
        if length == 0 {
            return false;
        }
        rest = &fraction[length..];
    }
    is_zone(rest)
}

pub(crate) fn format_of(text: &[u8]) -> Option<TimestampFormat> {
    if is_date(text) {
        Some(TimestampFormat::DateDmy)
    } else if is_time(text) {
        Some(TimestampFormat::TimeHms)
    } else if is_iso(text) {
        Some(TimestampFormat::Iso8601)
    } else {
        None
    }
}

/// O texto sem terminador de zeros no fim.
fn trim_terminator(bytes: &[u8]) -> &[u8] {
    let end = bytes.iter().rposition(|byte| *byte != 0).map_or(0, |last| last + 1);
    &bytes[..end]
}

fn name(format: TimestampFormat) -> &'static str {
    match format {
        TimestampFormat::DateDmy => "dd/mm/yyyy",
        TimestampFormat::TimeHms => "hh:mm:ss",
        TimestampFormat::Iso8601 => "ISO 8601",
    }
}

pub(crate) fn detect(field: &FieldSamples<'_>) -> Option<Candidate> {
    if field.samples.len() < MIN_SAMPLES {
        return None;
    }
    let mut found: Option<TimestampFormat> = None;
    for sample in &field.samples {
        let format = format_of(trim_terminator(sample.bytes))?;
        if *found.get_or_insert(format) != format {
            return None;
        }
    }
    let format = found?;
    let count = field.samples.len();
    Some(Candidate {
        semantics: SemanticClass::Timestamp,
        confidence: confidence_from_count(count),
        evidence: vec![format!("{} text in all {count} message(s)", name(format))],
        messages: field.evidence_messages(),
        rule: Some(DetectedRule::Timestamp(TimestampRule { format })),
        weak: false,
    })
}

#[cfg(test)]
mod tests {
    use camazotz_spec::Endianness;

    use super::*;
    use crate::detect::testing::build;

    fn detect_texts(items: &[&str]) -> Option<Candidate> {
        let bytes: Vec<Vec<u8>> = items.iter().map(|item| item.as_bytes().to_vec()).collect();
        let lens = vec![30; bytes.len()];
        let sessions = vec![0; bytes.len()];
        let field = build(&bytes, &lens, &sessions, Endianness::Big);
        detect(&field)
    }

    fn format(found: Option<Candidate>) -> TimestampFormat {
        match found.expect("timestamp").rule {
            Some(DetectedRule::Timestamp(rule)) => rule.format,
            other => panic!("regra inesperada: {other:?}"),
        }
    }

    #[test]
    fn given_dates_in_day_month_year_when_detecting_then_the_format_is_date_dmy() {
        let found = detect_texts(&["01/03/2025", "02/03/2025", "15/11/2024"]);
        assert_eq!(format(found), TimestampFormat::DateDmy);
    }

    #[test]
    fn given_times_of_day_when_detecting_then_the_format_is_time_hms() {
        let found = detect_texts(&["08:15:00", "12:30:45", "23:59:59"]);
        assert_eq!(format(found), TimestampFormat::TimeHms);
    }

    #[test]
    fn given_iso_8601_values_with_fraction_and_zone_when_detecting_then_the_format_is_iso() {
        let found = detect_texts(&[
            "2025-03-01T12:30:45Z",
            "2025-03-01T12:30:46.250Z",
            "2025-03-02 08:00:00+03:00",
        ]);
        assert_eq!(format(found), TimestampFormat::Iso8601);
    }

    #[test]
    fn given_a_zero_terminated_time_when_detecting_then_the_terminator_is_ignored() {
        let bytes = vec![b"08:15:00\0".to_vec(), b"09:15:00\0".to_vec()];
        let field = build(&bytes, &[12; 2], &[0; 2], Endianness::Big);
        assert!(detect(&field).is_some());
    }

    #[test]
    fn given_a_month_out_of_range_when_detecting_then_the_field_is_not_a_timestamp() {
        assert!(detect_texts(&["01/13/2025", "02/03/2025"]).is_none());
    }

    #[test]
    fn given_a_minute_out_of_range_when_detecting_then_the_field_is_not_a_timestamp() {
        assert!(detect_texts(&["08:61:00", "09:15:00"]).is_none());
    }

    #[test]
    fn given_two_formats_in_the_same_field_when_detecting_then_the_field_is_not_a_timestamp() {
        assert!(detect_texts(&["01/03/2025", "08:15:00"]).is_none());
    }

    #[test]
    fn given_plain_digits_when_detecting_then_the_field_is_not_a_timestamp() {
        assert!(detect_texts(&["0001020304", "0001020305"]).is_none());
    }

    #[test]
    fn given_a_single_message_with_an_unambiguous_format_when_detecting_then_the_field_is_a_timestamp() {
        assert_eq!(format(detect_texts(&["01/03/2025"])), TimestampFormat::DateDmy);
        assert_eq!(format(detect_texts(&["08:15:00"])), TimestampFormat::TimeHms);
        assert_eq!(
            format(detect_texts(&["2025-03-01T12:30:45Z"])),
            TimestampFormat::Iso8601
        );
    }

    #[test]
    fn given_a_single_message_with_text_that_only_resembles_a_time_when_detecting_then_it_is_not_a_timestamp() {
        for value in ["12:30", "08:61:00", "1/3/25", "0001020304"] {
            assert!(detect_texts(&[value]).is_none(), "{value}");
        }
    }

    #[test]
    fn given_an_iso_value_with_an_empty_fraction_when_detecting_then_the_field_is_not_a_timestamp() {
        assert!(detect_texts(&["2025-03-01T12:30:45.Z", "2025-03-01T12:30:46Z"]).is_none());
    }
}
