//! Log de sessão em JSON lines: toda mensagem recebida e enviada, com horário UTC, tipo casado, nível e motivo.

use std::io::{self, Write};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use camazotz_spec::{FallbackReason, FidelityLevel, ResponseFidelity};
use serde::Serialize;

use crate::hex;
use crate::plan::{Response, Unprompted};
use crate::schedule::Spontaneous;

/// Fonte de horário injetada, para o teste não depender do relógio.
pub type Clock = Box<dyn Fn() -> SystemTime + Send + Sync>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Event {
    Received,
    Sent,
    Error,
    Summary,
    Seed,
}

#[derive(Serialize)]
struct Entry<'a> {
    timestamp: String,
    session: u64,
    event: Event,
    #[serde(skip_serializing_if = "Option::is_none")]
    message_type: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    level: Option<FidelityLevel>,
    #[serde(skip_serializing_if = "Option::is_none")]
    fallback_reason: Option<FallbackReason>,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<&'a str>,
}

/// Destino único dos eventos de todas as sessões. A escrita é serializada por um mutex: cada entrada é uma linha.
pub struct SessionLog {
    writer: Mutex<Box<dyn Write + Send>>,
    clock: Clock,
}

impl SessionLog {
    pub fn new(writer: Box<dyn Write + Send>, clock: Clock) -> Self {
        Self {
            writer: Mutex::new(writer),
            clock,
        }
    }

    /// Com o relógio do sistema.
    pub fn with_system_clock(writer: Box<dyn Write + Send>) -> Self {
        Self::new(writer, Box::new(SystemTime::now))
    }

    /// Mensagem recebida. `fidelity` só vem quando o simulador não soube responder.
    pub fn received(
        &self,
        session: u64,
        message_type: Option<&str>,
        bytes: &[u8],
        fidelity: Option<ResponseFidelity>,
    ) -> io::Result<()> {
        self.write(Entry {
            timestamp: String::new(),
            session,
            event: Event::Received,
            message_type,
            hex: Some(hex::encode(bytes)),
            level: fidelity.map(|f| f.level),
            fallback_reason: fidelity.and_then(|f| f.fallback_reason),
            detail: fidelity.map(|_| "no recorded response for this request"),
        })
    }

    /// Mensagem que o simulador mandou sem pedido, com a base da iniciativa registrada na spec.
    pub fn sent_unprompted(&self, session: u64, unprompted: &Unprompted) -> io::Result<()> {
        let response = &unprompted.response;
        let mut detail = format!("device-initiated: {}", unprompted.basis.as_str());
        if let Some(reason) = &response.rewrite_reason {
            detail.push_str("; ");
            detail.push_str(reason);
        }
        self.write(Entry {
            timestamp: String::new(),
            session,
            event: Event::Sent,
            message_type: Some(&response.type_id),
            hex: Some(hex::encode(&response.bytes)),
            level: Some(response.fidelity.level),
            fallback_reason: response.fidelity.fallback_reason,
            detail: Some(&detail),
        })
    }

    /// Mensagem sem pedido mandada pelo ritmo medido ou pelo script de eventos.
    pub(crate) fn sent_spontaneous(&self, session: u64, spontaneous: &Spontaneous) -> io::Result<()> {
        let response = &spontaneous.response;
        let mut detail = spontaneous.detail.clone();
        if let Some(reason) = &response.rewrite_reason {
            detail.push_str("; ");
            detail.push_str(reason);
        }
        self.write(Entry {
            timestamp: String::new(),
            session,
            event: Event::Sent,
            message_type: Some(&response.type_id),
            hex: Some(hex::encode(&response.bytes)),
            level: Some(response.fidelity.level),
            fallback_reason: response.fidelity.fallback_reason,
            detail: Some(&detail),
        })
    }

    /// Semente do sorteio de tempo: com ela a sessão se repete.
    pub fn seed(&self, session: u64, base: u64, session_seed: u64) -> io::Result<()> {
        let detail = format!("seed={base} session_seed={session_seed}");
        self.write(Entry {
            timestamp: String::new(),
            session,
            event: Event::Seed,
            message_type: None,
            hex: None,
            level: None,
            fallback_reason: None,
            detail: Some(&detail),
        })
    }

    /// Resumo do fim da sessão: pedidos sem gravação e mensagens espontâneas.
    pub fn summary(&self, session: u64, unknown_requests: u64, sent_unprompted: u64) -> io::Result<()> {
        let detail = format!("unknown_requests={unknown_requests} sent_unprompted={sent_unprompted}");
        self.write(Entry {
            timestamp: String::new(),
            session,
            event: Event::Summary,
            message_type: None,
            hex: None,
            level: None,
            fallback_reason: None,
            detail: Some(&detail),
        })
    }

    pub fn sent(&self, session: u64, response: &Response) -> io::Result<()> {
        self.write(Entry {
            timestamp: String::new(),
            session,
            event: Event::Sent,
            message_type: Some(&response.type_id),
            hex: Some(hex::encode(&response.bytes)),
            level: Some(response.fidelity.level),
            fallback_reason: response.fidelity.fallback_reason,
            detail: response.rewrite_reason.as_deref(),
        })
    }

    /// Falha que encerrou a sessão.
    pub fn error(&self, session: u64, detail: &str) -> io::Result<()> {
        self.write(Entry {
            timestamp: String::new(),
            session,
            event: Event::Error,
            message_type: None,
            hex: None,
            level: None,
            fallback_reason: None,
            detail: Some(detail),
        })
    }

    fn write(&self, mut entry: Entry<'_>) -> io::Result<()> {
        entry.timestamp = format_utc((self.clock)());
        let mut line = serde_json::to_string(&entry).map_err(io::Error::from)?;
        line.push('\n');
        let mut writer = self.writer.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        writer.write_all(line.as_bytes())?;
        writer.flush()
    }
}

/// ISO 8601 em UTC com milissegundos e `Z`. Horário anterior a 1970 vira a época.
pub fn format_utc(time: SystemTime) -> String {
    let since_epoch = time.duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO);
    let seconds = since_epoch.as_secs();
    let (year, month, day) = civil_from_days(seconds / 86_400);
    let in_day = seconds % 86_400;
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        in_day / 3600,
        in_day % 3600 / 60,
        in_day % 60,
        since_epoch.subsec_millis()
    )
}

/// Dias desde 1970-01-01 para data civil (algoritmo de Howard Hinnant, calendário gregoriano proléptico).
pub(crate) fn civil_from_days(days: u64) -> (u64, u64, u64) {
    let shifted = days + 719_468;
    let era = shifted / 146_097;
    let day_of_era = shifted % 146_097;
    let year_of_era = (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(seconds: u64, millis: u32) -> SystemTime {
        UNIX_EPOCH + Duration::new(seconds, millis * 1_000_000)
    }

    #[test]
    fn formats_the_epoch() {
        assert_eq!(format_utc(UNIX_EPOCH), "1970-01-01T00:00:00.000Z");
    }

    #[test]
    fn formats_a_known_instant_with_milliseconds() {
        assert_eq!(format_utc(at(1_000_000_000, 42)), "2001-09-09T01:46:40.042Z");
    }

    #[test]
    fn formats_a_leap_day() {
        assert_eq!(format_utc(at(1_709_164_800, 0)), "2024-02-29T00:00:00.000Z");
    }

    #[test]
    fn formats_the_last_second_of_a_year() {
        assert_eq!(format_utc(at(1_767_225_599, 999)), "2025-12-31T23:59:59.999Z");
    }
}
