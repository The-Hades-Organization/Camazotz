//! Deslocamento constante entre timestamps do mesmo corpo JSON: se, em toda mensagem do tipo, um caminho de data e hora
//! fica a uma diferença fixa de outro (hora local = hora UTC menos um deslocamento), o simulador precisa manter a
//! diferença ao regenerar os dois, em vez de gerar "agora" para cada um.

use camazotz_spec::{JsonClass, JsonField, JsonTimestampFormat};
use serde_json::Value;

use crate::json_fields::ParsedBody;

/// Mensagens, no mínimo, em que os dois caminhos aparecem juntos para a diferença valer como regra.
const MIN_SAMPLES: usize = 2;

/// Segundos desde a época de um valor JSON no formato dado. Só formatos que identificam um instante absoluto entram:
/// data (`dd/mm/aaaa`) e hora do dia (`hh:mm:ss`) não, porque a diferença deles não é um deslocamento estável.
fn seconds(format: JsonTimestampFormat, value: &Value) -> Option<i64> {
    match format {
        JsonTimestampFormat::EpochSeconds => Some(value.as_f64()?.floor() as i64),
        JsonTimestampFormat::EpochMillis => Some(value.as_i64()?.div_euclid(1000)),
        JsonTimestampFormat::Iso8601 => iso_seconds(value.as_str()?),
        JsonTimestampFormat::DateDmy | JsonTimestampFormat::TimeHms => None,
    }
}

fn number(text: &str) -> Option<i64> {
    text.bytes()
        .all(|byte| byte.is_ascii_digit())
        .then(|| text.parse().ok())?
}

/// `aaaa-mm-ddThh:mm:ss` (ou com espaço no lugar do `T`); frações e fuso não entram na conta.
fn iso_seconds(text: &str) -> Option<i64> {
    let (date, rest) = text.split_once(['T', ' '])?;
    let mut parts = date.split('-');
    let (year, month, day) = (number(parts.next()?)?, number(parts.next()?)?, number(parts.next()?)?);
    let clock = rest.get(..8)?;
    let mut parts = clock.split(':');
    let (hour, minute, second) = (number(parts.next()?)?, number(parts.next()?)?, number(parts.next()?)?);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    // Dias desde 1970-01-01 (Howard Hinnant).
    let shifted_year = if month <= 2 { year - 1 } else { year };
    let era = shifted_year.div_euclid(400);
    let year_of_era = shifted_year - era * 400;
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;
    Some(days * 86_400 + hour * 3600 + minute * 60 + second)
}

/// A diferença `path` menos `base` quando é a mesma em todas as mensagens em que os dois aparecem (e não é zero).
fn constant_difference(
    bodies: &[&ParsedBody],
    base: (&str, JsonTimestampFormat),
    path: (&str, JsonTimestampFormat),
) -> Option<i64> {
    let mut found: Option<i64> = None;
    let mut samples = 0;
    for body in bodies {
        let (Some(left), Some(right)) = (body.scalar(path.0), body.scalar(base.0)) else {
            continue;
        };
        let difference = seconds(path.1, left)? - seconds(base.1, right)?;
        if *found.get_or_insert(difference) != difference {
            return None;
        }
        samples += 1;
    }
    found.filter(|difference| *difference != 0 && samples >= MIN_SAMPLES)
}

/// Troca para `TimestampOffset` o caminho que fica a uma diferença constante de um caminho `Timestamp` anterior.
/// Um caminho derivado nunca serve de base: não há cadeia.
pub(crate) fn link_offsets(fields: &mut [JsonField], bodies: &[&ParsedBody]) {
    for index in 0..fields.len() {
        let JsonClass::Timestamp { format } = fields[index].semantics else {
            continue;
        };
        if fields[index].path.contains("[]") {
            continue;
        }
        let found = fields[..index].iter().find_map(|candidate| {
            let JsonClass::Timestamp { format: base_format } = candidate.semantics else {
                return None;
            };
            let seconds = constant_difference(bodies, (&candidate.path, base_format), (&fields[index].path, format))?;
            Some((candidate.path.clone(), seconds))
        });
        if let Some((offset_from, seconds)) = found {
            fields[index].semantics = JsonClass::TimestampOffset {
                format,
                offset_from,
                seconds,
            };
        }
    }
}

#[cfg(test)]
mod tests {
    use camazotz_capture::SessionId;
    use camazotz_spec::{Confidence, JsonType};

    use super::*;
    use crate::json_fields::parse_body;

    fn field(path: &str) -> JsonField {
        JsonField {
            path: path.to_owned(),
            json_type: JsonType::String,
            optional: false,
            range: None,
            length: None,
            semantics: JsonClass::Timestamp {
                format: JsonTimestampFormat::Iso8601,
            },
            confidence: Confidence::new(1.0).unwrap(),
            evidence: Vec::new(),
        }
    }

    fn bodies(texts: &[&str]) -> Vec<ParsedBody> {
        texts
            .iter()
            .enumerate()
            .map(|(index, text)| parse_body(text.as_bytes(), index, SessionId(0)).unwrap())
            .collect()
    }

    fn link(texts: &[&str]) -> Vec<JsonClass> {
        let parsed = bodies(texts);
        let refs: Vec<&ParsedBody> = parsed.iter().collect();
        let mut fields = vec![field("$.utc"), field("$.local")];
        link_offsets(&mut fields, &refs);
        fields.into_iter().map(|field| field.semantics).collect()
    }

    #[test]
    fn given_a_constant_difference_when_linking_then_the_later_path_is_derived() {
        let classes = link(&[
            r#"{"utc":"2025-03-01T12:00:00","local":"2025-03-01T09:00:00"}"#,
            r#"{"utc":"2025-03-01T12:00:07","local":"2025-03-01T09:00:07"}"#,
            r#"{"utc":"2025-03-02T00:30:00","local":"2025-03-01T21:30:00"}"#,
        ]);
        assert!(matches!(classes[0], JsonClass::Timestamp { .. }));
        assert_eq!(
            classes[1],
            JsonClass::TimestampOffset {
                format: JsonTimestampFormat::Iso8601,
                offset_from: "$.utc".to_owned(),
                seconds: -10_800,
            }
        );
    }

    #[test]
    fn given_a_varying_difference_when_linking_then_both_stay_independent() {
        let classes = link(&[
            r#"{"utc":"2025-03-01T12:00:00","local":"2025-03-01T09:00:00"}"#,
            r#"{"utc":"2025-03-01T12:00:07","local":"2025-03-01T09:05:07"}"#,
        ]);
        assert!(classes.iter().all(|class| matches!(class, JsonClass::Timestamp { .. })));
    }

    #[test]
    fn given_a_single_sample_when_linking_then_no_rule_is_claimed() {
        let classes = link(&[r#"{"utc":"2025-03-01T12:00:00","local":"2025-03-01T09:00:00"}"#]);
        assert!(classes.iter().all(|class| matches!(class, JsonClass::Timestamp { .. })));
    }
}
