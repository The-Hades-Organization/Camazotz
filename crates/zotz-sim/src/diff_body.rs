//! Comparação de dois corpos JSON que só diferem na data ou na hora: os dois lados escrevem o próprio relógio, e um
//! segundo pode virar entre uma resposta e outra. Os caminhos que a especificação diz serem timestamp são conferidos
//! com tolerância; o resto do corpo continua comparado byte a byte.

use std::collections::BTreeMap;
use std::ops::Range;

use zotz_spec::{
    BodySchema, JsonClass, JsonNode, JsonScan, JsonTimestampFormat, JsonType, TimestampFormat, scan_json_prefix,
};

use crate::diff_compare::TIMESTAMP_TOLERANCE_SECONDS;
use crate::timestamp::{distance_seconds, parse_seconds};

const MILLIS_PER_SECOND: i64 = 1000;
/// Tamanho de `aaaa-mm-ddThh:mm:ss`, `dd/mm/aaaa` e `hh:mm:ss`.
const ISO_WIDTH: usize = 19;
const DATE_WIDTH: usize = 10;
const TIME_WIDTH: usize = 8;
/// Posição do separador entre a data e a hora no ISO 8601, que pode ser `T` ou espaço.
const ISO_SEPARATOR_AT: usize = 10;

/// O que a comparação de dois corpos concluiu.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum BodyVerdict {
    /// Iguais, a não ser por timestamps dentro da tolerância.
    Holds,
    /// Diferem fora dos timestamps, ou não dá para lê-los como corpos do mesmo formato.
    Differs,
    /// Só um timestamp do candidato está fora da regra.
    Violates(String),
}

/// Compara os corpos `reference` e `candidate` (os bytes do campo que os contém). Com `skip_distance`, a referência é
/// uma gravação antiga: o timestamp do candidato só precisa estar no formato.
pub(crate) fn compare_bodies(
    schema: &BodySchema,
    reference: &[u8],
    candidate: &[u8],
    skip_distance: bool,
) -> BodyVerdict {
    if reference == candidate {
        return BodyVerdict::Holds;
    }
    let formats = timestamp_paths(schema);
    let (Some(left), Some(right)) = (scan_json_prefix(reference), scan_json_prefix(candidate)) else {
        return BodyVerdict::Differs;
    };
    let (left, right) = (stamps(&left, &formats), stamps(&right, &formats));
    let same_paths = left.len() == right.len()
        && left
            .iter()
            .zip(&right)
            .all(|((old, _), (new, _))| old.path == new.path && old.kind == new.kind);
    if !same_paths || without(reference, &left) != without(candidate, &right) {
        return BodyVerdict::Differs;
    }
    for ((old, format), (new, _)) in left.iter().zip(&right) {
        let path = &new.path;
        let (old, new) = (&reference[old.span.clone()], &candidate[new.span.clone()]);
        if old == new {
            continue;
        }
        let Some(new) = Stamp::read(*format, new) else {
            return BodyVerdict::Violates(format!("{path}: not a valid {} timestamp", format.as_str()));
        };
        let Some(old) = Stamp::read(*format, old) else {
            return BodyVerdict::Differs;
        };
        if old.around != new.around {
            return BodyVerdict::Differs;
        }
        let gap = distance_seconds(text_format(*format), old.seconds, new.seconds);
        if !skip_distance && gap > TIMESTAMP_TOLERANCE_SECONDS {
            return BodyVerdict::Violates(format!(
                "{path}: differs from the reference by {gap} s (tolerance {TIMESTAMP_TOLERANCE_SECONDS} s)"
            ));
        }
    }
    BodyVerdict::Holds
}

/// O corpo tem algum caminho de data ou hora.
pub(crate) fn has_timestamps(schema: &BodySchema) -> bool {
    !timestamp_paths(schema).is_empty()
}

fn timestamp_paths(schema: &BodySchema) -> BTreeMap<&str, JsonTimestampFormat> {
    schema
        .json_fields()
        .iter()
        .filter_map(|field| match &field.semantics {
            JsonClass::Timestamp { format } | JsonClass::TimestampOffset { format, .. } => {
                Some((field.path.as_str(), *format))
            }
            _ => None,
        })
        .collect()
}

/// Os valores de data ou hora do corpo, na ordem em que aparecem.
fn stamps<'a>(
    scan: &'a JsonScan,
    formats: &BTreeMap<&str, JsonTimestampFormat>,
) -> Vec<(&'a JsonNode, JsonTimestampFormat)> {
    scan.nodes
        .iter()
        .filter(|node| matches!(node.kind, JsonType::Integer | JsonType::Number | JsonType::String))
        .filter_map(|node| formats.get(node.path.as_str()).map(|format| (node, *format)))
        .collect()
}

/// Os trechos de `bytes` entre os valores de data ou hora.
fn without<'a>(bytes: &'a [u8], stamps: &[(&JsonNode, JsonTimestampFormat)]) -> Vec<&'a [u8]> {
    let mut parts = Vec::with_capacity(stamps.len() + 1);
    let mut from = 0;
    for Range { start, end } in stamps.iter().map(|(node, _)| node.span.clone()) {
        parts.push(&bytes[from..start]);
        from = end;
    }
    parts.push(&bytes[from..]);
    parts
}

/// Um valor de data ou hora: o instante em segundos e o texto em volta dele (preenchimento e fuso), que tem de ser igual
/// dos dois lados. A fração de segundo não conta.
struct Stamp<'a> {
    seconds: i64,
    around: (&'a str, &'a str),
}

impl<'a> Stamp<'a> {
    fn read(format: JsonTimestampFormat, value: &'a [u8]) -> Option<Self> {
        let text = std::str::from_utf8(value).ok()?;
        let width = match format {
            JsonTimestampFormat::EpochSeconds => {
                let whole = text.split_once('.').map_or(text, |(whole, _)| whole);
                return Self::number(whole.parse().ok()?);
            }
            JsonTimestampFormat::EpochMillis => return Self::number(text.parse::<i64>().ok()? / MILLIS_PER_SECOND),
            JsonTimestampFormat::DateDmy => DATE_WIDTH,
            JsonTimestampFormat::TimeHms => TIME_WIDTH,
            JsonTimestampFormat::Iso8601 => ISO_WIDTH,
        };
        let inner = text.strip_prefix('"')?.strip_suffix('"')?;
        let (before, stamp) = inner.split_at(inner.len() - inner.trim_start_matches(' ').len());
        let (stamp, after) = stamp.split_at_checked(width)?;
        let (stamp, after) = if format == JsonTimestampFormat::Iso8601 {
            let after = after.strip_prefix('.').map_or(after, |rest| {
                rest.trim_start_matches(|digit: char| digit.is_ascii_digit())
            });
            let (date, time) = stamp.split_at_checked(ISO_SEPARATOR_AT)?;
            let time = time.strip_prefix(['T', ' '])?;
            (format!("{date}T{time}"), after)
        } else {
            (stamp.to_owned(), after)
        };
        Some(Self {
            seconds: parse_seconds(text_format(format), stamp.as_bytes())?,
            around: (before, after),
        })
    }

    fn number(seconds: i64) -> Option<Self> {
        Some(Self {
            seconds,
            around: ("", ""),
        })
    }
}

/// O formato de texto com as mesmas regras de leitura e de distância; o instante numérico conta como data e hora.
fn text_format(format: JsonTimestampFormat) -> TimestampFormat {
    match format {
        JsonTimestampFormat::DateDmy => TimestampFormat::DateDmy,
        JsonTimestampFormat::TimeHms => TimestampFormat::TimeHms,
        JsonTimestampFormat::EpochSeconds | JsonTimestampFormat::EpochMillis | JsonTimestampFormat::Iso8601 => {
            TimestampFormat::Iso8601
        }
    }
}

#[cfg(test)]
mod tests {
    use zotz_spec::{Confidence, JsonField};

    use super::*;

    fn schema(paths: &[(&str, JsonTimestampFormat)]) -> BodySchema {
        let fields = paths
            .iter()
            .map(|(path, format)| JsonField {
                path: (*path).to_owned(),
                json_type: JsonType::String,
                optional: false,
                range: None,
                length: None,
                semantics: JsonClass::Timestamp { format: *format },
                confidence: Confidence::new(1.0).unwrap(),
                evidence: vec![0],
            })
            .collect();
        BodySchema::Json { fields }
    }

    fn sync() -> BodySchema {
        schema(&[
            ("$.epoch", JsonTimestampFormat::EpochSeconds),
            ("$.at", JsonTimestampFormat::Iso8601),
        ])
    }

    fn body(offset: i32, epoch: u64, at: &str) -> Vec<u8> {
        format!(r#"{{"offset_ms":{offset},"epoch":{epoch},"at":"{at}"}}"#).into_bytes()
    }

    #[test]
    fn given_bodies_written_across_a_second_when_comparing_then_they_are_equivalent() {
        let before = body(-50, 1_798_116_518, "2026-12-24T12:48:38Z");
        let after = body(-50, 1_798_116_519, "2026-12-24T12:48:39Z");
        assert_eq!(compare_bodies(&sync(), &before, &after, false), BodyVerdict::Holds);
        assert_eq!(compare_bodies(&sync(), &after, &before, false), BodyVerdict::Holds);
    }

    #[test]
    fn given_a_difference_outside_the_timestamps_when_comparing_then_it_still_counts() {
        let reference = body(-50, 1_798_116_518, "2026-12-24T12:48:38Z");
        for other in [
            body(-51, 1_798_116_519, "2026-12-24T12:48:39Z"),
            body(-50, 1_798_116_518, "2026-12-24T12:48:39+03:00"),
            br#"{"offset_ms":-50,"epoch":1798116518}"#.to_vec(),
            b"not json".to_vec(),
        ] {
            assert_eq!(compare_bodies(&sync(), &reference, &other, false), BodyVerdict::Differs);
        }
    }

    #[test]
    fn given_a_wrong_clock_when_comparing_then_it_violates_the_tolerance_unless_the_reference_is_a_recording() {
        let reference = body(0, 1_798_116_518, "2026-12-24T12:48:38Z");
        let late = body(0, 1_798_116_524, "2026-12-24T12:48:44Z");
        let BodyVerdict::Violates(reason) = compare_bodies(&sync(), &reference, &late, false) else {
            panic!("6 s must not pass");
        };
        assert!(
            reason.starts_with("$.epoch: differs from the reference by 6 s"),
            "{reason}"
        );
        assert_eq!(compare_bodies(&sync(), &reference, &late, true), BodyVerdict::Holds);
        let broken = body(0, 1_798_116_518, "2026-13-24T12:48:38Z");
        let BodyVerdict::Violates(reason) = compare_bodies(&sync(), &reference, &broken, true) else {
            panic!("month 13 must not pass");
        };
        assert_eq!(reason, "$.at: not a valid ISO 8601 timestamp");
    }

    #[test]
    fn given_the_other_formats_when_comparing_then_each_is_read_in_its_own_unit() {
        let one = |format, left: &str, right: &str| {
            let body = |value: &str| format!(r#"{{"t":{value}}}"#).into_bytes();
            compare_bodies(&schema(&[("$.t", format)]), &body(left), &body(right), false)
        };
        use JsonTimestampFormat::{DateDmy, EpochMillis, EpochSeconds, Iso8601, TimeHms};
        assert_eq!(one(EpochMillis, "1798116518999", "1798116519001"), BodyVerdict::Holds);
        assert!(matches!(
            one(EpochMillis, "1798116518999", "1798116529001"),
            BodyVerdict::Violates(_)
        ));
        assert_eq!(one(EpochSeconds, "1798116518.98", "1798116519.02"), BodyVerdict::Holds);
        assert_eq!(one(TimeHms, r#""23:59:59""#, r#""00:00:00""#), BodyVerdict::Holds);
        assert_eq!(one(TimeHms, r#"" 12:00:00""#, r#""12:00:01""#), BodyVerdict::Differs);
        assert!(matches!(
            one(DateDmy, r#""24/12/2026""#, r#""24/11/2026""#),
            BodyVerdict::Violates(_)
        ));
        let spaced = one(Iso8601, r#""2026-12-24 12:00:00.98Z""#, r#""2026-12-24 12:00:01.02Z""#);
        assert_eq!(spaced, BodyVerdict::Holds);
    }
}
