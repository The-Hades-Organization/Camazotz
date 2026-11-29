//! Timestamps em texto: gerar o horário atual no formato da regra e ler um texto de volta para comparar.

use std::time::{SystemTime, UNIX_EPOCH};

use camazotz_spec::TimestampFormat;

use crate::log::civil_from_days;

const SECONDS_PER_DAY: i64 = 86_400;
/// Tamanho de `aaaa-mm-ddThh:mm:ss`.
const ISO_BASE_WIDTH: usize = 19;
/// Tamanho de `.mmm`.
const ISO_MILLIS_WIDTH: usize = 4;

/// Forma exata do texto, já resolvida contra a largura do campo e a amostra gravada.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StampLayout {
    DateDmy,
    TimeHms,
    /// ISO 8601 em UTC; `millis` acrescenta `.mmm` e `zulu` acrescenta o `Z` final.
    Iso {
        millis: bool,
        zulu: bool,
    },
}

impl StampLayout {
    /// Resolve o formato da regra contra a largura do campo. ISO 8601 tem frações e fuso opcionais: a amostra gravada
    /// diz quais aparecem. `None` quando a largura não fecha com nenhuma forma conhecida.
    pub fn resolve(format: TimestampFormat, width: usize, sample: &[u8]) -> Option<Self> {
        let layout = match format {
            TimestampFormat::DateDmy => Self::DateDmy,
            TimestampFormat::TimeHms => Self::TimeHms,
            TimestampFormat::Iso8601 => Self::Iso {
                millis: sample.get(ISO_BASE_WIDTH) == Some(&b'.'),
                zulu: sample.last() == Some(&b'Z'),
            },
        };
        (layout.width() == width).then_some(layout)
    }

    pub fn width(self) -> usize {
        match self {
            Self::DateDmy => 10,
            Self::TimeHms => 8,
            Self::Iso { millis, zulu } => {
                ISO_BASE_WIDTH + if millis { ISO_MILLIS_WIDTH } else { 0 } + usize::from(zulu)
            }
        }
    }

    /// O horário `now`, em UTC, na forma do layout.
    pub fn render(self, now: SystemTime) -> Vec<u8> {
        let since_epoch = now.duration_since(UNIX_EPOCH).unwrap_or_default();
        let seconds = since_epoch.as_secs();
        let (year, month, day) = civil_from_days(seconds / 86_400);
        let in_day = seconds % 86_400;
        let (hour, minute, second) = (in_day / 3600, in_day % 3600 / 60, in_day % 60);
        let text = match self {
            Self::DateDmy => format!("{day:02}/{month:02}/{year:04}"),
            Self::TimeHms => format!("{hour:02}:{minute:02}:{second:02}"),
            Self::Iso { millis, zulu } => {
                let fraction = if millis {
                    format!(".{:03}", since_epoch.subsec_millis())
                } else {
                    String::new()
                };
                let zone = if zulu { "Z" } else { "" };
                format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}{fraction}{zone}")
            }
        };
        text.into_bytes()
    }
}

/// Lê o texto como um instante em segundos: data em dias desde a época, hora em segundos do dia, ISO desde a época.
/// `None` quando o texto não tem o formato ou os números saem da faixa (mês 13, hora 25).
pub fn parse_seconds(format: TimestampFormat, text: &[u8]) -> Option<i64> {
    let text = std::str::from_utf8(text).ok()?;
    match format {
        TimestampFormat::DateDmy => {
            let (day, rest) = text.split_once('/')?;
            let (month, year) = rest.split_once('/')?;
            Some(days_from_civil(number(year, 4)?, number(month, 2)?, number(day, 2)?)? * SECONDS_PER_DAY)
        }
        TimestampFormat::TimeHms => time_of_day(text),
        TimestampFormat::Iso8601 => {
            let (date, rest) = text.split_once('T')?;
            let mut parts = date.split('-');
            let (year, month, day) = (parts.next()?, parts.next()?, parts.next()?);
            let days = days_from_civil(number(year, 4)?, number(month, 2)?, number(day, 2)?)?;
            // Frações e fuso não entram na comparação em segundos.
            let clock = rest.get(..8)?;
            Some(days * SECONDS_PER_DAY + time_of_day(clock)?)
        }
    }
}

/// Distância entre dois instantes de `format`. Hora do dia dá a volta à meia-noite.
pub fn distance_seconds(format: TimestampFormat, left: i64, right: i64) -> i64 {
    let gap = (left - right).abs();
    match format {
        TimestampFormat::TimeHms => gap.min(SECONDS_PER_DAY - gap),
        TimestampFormat::DateDmy | TimestampFormat::Iso8601 => gap,
    }
}

fn time_of_day(text: &str) -> Option<i64> {
    let mut parts = text.split(':');
    let (hour, minute, second) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() {
        return None;
    }
    let (hour, minute, second) = (number(hour, 2)?, number(minute, 2)?, number(second, 2)?);
    (hour < 24 && minute < 60 && second < 60).then(|| hour * 3600 + minute * 60 + second)
}

/// Número decimal com exatamente `digits` dígitos ASCII.
fn number(text: &str, digits: usize) -> Option<i64> {
    if text.len() != digits || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// Dias desde 1970-01-01 de uma data civil válida (inverso de `civil_from_days`, Howard Hinnant).
fn days_from_civil(year: i64, month: i64, day: i64) -> Option<i64> {
    if !(1..=12).contains(&month) || day < 1 || day > days_in_month(year, month) {
        return None;
    }
    let shifted_year = if month <= 2 { year - 1 } else { year };
    let era = shifted_year.div_euclid(400);
    let year_of_era = shifted_year - era * 400;
    let month_index = (month + 9) % 12;
    let day_of_year = (153 * month_index + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    Some(era * 146_097 + day_of_era - 719_468)
}

fn days_in_month(year: i64, month: i64) -> i64 {
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn at(seconds: u64, millis: u32) -> SystemTime {
        UNIX_EPOCH + Duration::new(seconds, millis * 1_000_000)
    }

    #[test]
    fn renders_date_and_time_in_the_rule_format() {
        // 2024-02-29 13:05:09 UTC.
        let now = at(1_709_211_909, 0);
        assert_eq!(StampLayout::DateDmy.render(now), b"29/02/2024");
        assert_eq!(StampLayout::TimeHms.render(now), b"13:05:09");
    }

    #[test]
    fn renders_iso_with_fraction_and_zone_as_recorded() {
        let now = at(1_709_211_909, 42);
        let layout = StampLayout::resolve(TimestampFormat::Iso8601, 24, b"2025-03-01T12:30:45.123Z").unwrap();
        assert_eq!(layout.render(now), b"2024-02-29T13:05:09.042Z");
        let plain = StampLayout::resolve(TimestampFormat::Iso8601, 19, b"2025-03-01T12:30:45").unwrap();
        assert_eq!(plain.render(now), b"2024-02-29T13:05:09");
    }

    #[test]
    fn a_width_that_does_not_fit_the_format_has_no_layout() {
        assert_eq!(StampLayout::resolve(TimestampFormat::TimeHms, 9, b"12:30:45 "), None);
    }

    #[test]
    fn parse_round_trips_what_render_writes() {
        let now = at(1_709_211_909, 0);
        let text = StampLayout::Iso {
            millis: false,
            zulu: true,
        }
        .render(now);
        assert_eq!(parse_seconds(TimestampFormat::Iso8601, &text), Some(1_709_211_909));
    }

    #[test]
    fn parse_rejects_numbers_out_of_range() {
        assert_eq!(parse_seconds(TimestampFormat::DateDmy, b"31/02/2024"), None);
        assert_eq!(parse_seconds(TimestampFormat::DateDmy, b"01/13/2024"), None);
        assert_eq!(parse_seconds(TimestampFormat::TimeHms, b"24:00:00"), None);
        assert_eq!(parse_seconds(TimestampFormat::TimeHms, b"12:60:00"), None);
        assert_eq!(parse_seconds(TimestampFormat::TimeHms, b"1:2:3"), None);
    }

    #[test]
    fn time_of_day_distance_wraps_at_midnight() {
        let late = parse_seconds(TimestampFormat::TimeHms, b"23:59:58").unwrap();
        let early = parse_seconds(TimestampFormat::TimeHms, b"00:00:02").unwrap();
        assert_eq!(distance_seconds(TimestampFormat::TimeHms, late, early), 4);
    }
}
