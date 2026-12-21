//! Log de sessão em JSON lines: toda mensagem recebida e enviada, com horário UTC, tipo casado, nível e motivo.

use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, Write};
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use camazotz_spec::{FallbackReason, FidelityLevel, ResponseFidelity};
use serde::Serialize;

use crate::hex;
use crate::plan::{Response, StateTrace, Unprompted};
use crate::schedule::Spontaneous;

/// Fonte de horário injetada, para o teste não depender do relógio.
pub type Clock = Box<dyn Fn() -> SystemTime + Send + Sync>;

/// Motivo do log para o pedido repetido dentro da janela de resposta.
const RETRANSMISSION: &str = "retransmission";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Event {
    Received,
    Sent,
    Error,
    Summary,
    /// Pedido que a política `strict` recusou por não ser esperado no estado.
    Refused,
    Seed,
    /// Um gancho de comportamento (N5) suprimiu uma mensagem ou teve a edição rejeitada.
    Hook,
    /// Aviso da execução, sem sessão.
    Note,
    /// O cliente vai discar de novo depois de a conexão cair.
    Reconnect,
    /// Contadores da janela que acabou (`--stats`).
    Stats,
}

/// Quanto o log de sessão registra. Os contadores de `--stats` contam tudo, seja qual for o detalhe.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum LogDetail {
    /// Toda mensagem recebida e enviada, com os bytes (o padrão).
    #[default]
    Full,
    /// Sem as mensagens: início (semente), fim, desvios, ganchos, avisos, erros e contadores.
    Sessions,
    /// Só erros, avisos e contadores.
    Errors,
}

impl LogDetail {
    fn keeps(self, event: Event) -> bool {
        match self {
            Self::Full => true,
            Self::Sessions => !matches!(event, Event::Received | Event::Sent),
            Self::Errors => matches!(event, Event::Error | Event::Note | Event::Stats),
        }
    }
}

impl FromStr for LogDetail {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text {
            "full" => Ok(Self::Full),
            "sessions" => Ok(Self::Sessions),
            "errors" => Ok(Self::Errors),
            other => Err(format!(
                "unknown log detail `{other}` (expected `full`, `sessions` or `errors`)"
            )),
        }
    }
}

impl fmt::Display for LogDetail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Full => "full",
            Self::Sessions => "sessions",
            Self::Errors => "errors",
        })
    }
}

/// Contadores de uma janela de `--stats`: o que passou pelo log desde a última entrada `stats`.
#[derive(Debug, Default, Serialize)]
struct Counters {
    /// Mensagens recebidas.
    received: u64,
    /// Respostas e mensagens espontâneas enviadas.
    sent: u64,
    /// Pedidos que ficaram sem resposta (`unknown_request`).
    unanswered: u64,
    errors: u64,
    sessions_opened: u64,
    sessions_closed: u64,
    /// Sessões abertas no fim da janela (não zera).
    sessions_open: u64,
    /// Enviadas por tipo da mensagem.
    sent_by_type: BTreeMap<String, u64>,
    /// Pedaços de fluxo do dispositivo enviados (não viram linha do log: só contam aqui).
    #[serde(skip_serializing_if = "is_zero")]
    streamed: u64,
    #[serde(skip_serializing_if = "is_zero")]
    streamed_bytes: u64,
    /// Pedaços enviados por nome do fluxo.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    streamed_by_type: BTreeMap<String, u64>,
}

fn is_zero(value: &u64) -> bool {
    *value == 0
}

/// Bytes que a linha do log mostra em hexadecimal: codificados só ao serializar, para a entrada que o nível de detalhe
/// descarta não pagar a codificação.
struct Hex<'a>(&'a [u8]);

impl Serialize for Hex<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex::encode(self.0))
    }
}

#[derive(Serialize)]
struct Entry<'a> {
    timestamp: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    instance: Option<usize>,
    session: u64,
    event: Event,
    #[serde(skip_serializing_if = "Option::is_none")]
    message_type: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    hex: Option<Hex<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    level: Option<FidelityLevel>,
    #[serde(skip_serializing_if = "Option::is_none")]
    fallback_reason: Option<FallbackReason>,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<&'a str>,
    /// Estado da conversa antes e depois da mensagem, quando a spec tem máquina de estados.
    #[serde(skip_serializing_if = "Option::is_none")]
    state_before: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    state_after: Option<&'a str>,
    /// Por que o pedido não era esperado no estado (`unexpected_type`, `setup_incomplete`).
    #[serde(skip_serializing_if = "Option::is_none")]
    state_deviation: Option<&'static str>,
    /// Duração da janela e contadores de uma entrada `stats`.
    #[serde(skip_serializing_if = "Option::is_none")]
    window_ms: Option<u128>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stats: Option<&'a Counters>,
}

impl Default for Entry<'_> {
    fn default() -> Self {
        Self {
            instance: None,
            timestamp: String::new(),
            session: 0,
            event: Event::Error,
            message_type: None,
            hex: None,
            level: None,
            fallback_reason: None,
            detail: None,
            state_before: None,
            state_after: None,
            state_deviation: None,
            window_ms: None,
            stats: None,
        }
    }
}

/// Destino único dos eventos de todas as sessões. A escrita é serializada por um mutex: cada entrada é uma linha.
pub struct SessionLog {
    shared: Arc<Shared>,
    /// Instância que escreve; `None` num simulador de um dispositivo só, e o campo some do log.
    instance: Option<usize>,
}

struct Shared {
    writer: Mutex<Box<dyn Write + Send>>,
    clock: Clock,
    detail: LogDetail,
    counters: Mutex<Counters>,
}

impl SessionLog {
    pub fn new(writer: Box<dyn Write + Send>, clock: Clock) -> Self {
        Self {
            shared: Arc::new(Shared {
                writer: Mutex::new(writer),
                clock,
                detail: LogDetail::Full,
                counters: Mutex::new(Counters::default()),
            }),
            instance: None,
        }
    }

    /// O mesmo log com outro nível de detalhe; chame antes de criar as visões por instância.
    pub fn with_detail(self, detail: LogDetail) -> Self {
        match Arc::try_unwrap(self.shared) {
            Ok(shared) => Self {
                shared: Arc::new(Shared { detail, ..shared }),
                instance: self.instance,
            },
            // Já compartilhado: o detalhe fica como estava.
            Err(shared) => Self {
                shared,
                instance: self.instance,
            },
        }
    }

    /// Uma sessão abriu (conta para `--stats`; não escreve nada).
    pub(crate) fn session_opened(&self) {
        let mut counters = self.counters();
        counters.sessions_opened += 1;
        counters.sessions_open += 1;
    }

    /// Um pedaço de fluxo saiu: conta para `--stats` e não escreve nada, para o log não crescer um registro por pacote.
    pub(crate) fn streamed(&self, name: &str, bytes: usize) {
        let mut counters = self.counters();
        counters.streamed += 1;
        counters.streamed_bytes += bytes as u64;
        match counters.streamed_by_type.get_mut(name) {
            Some(count) => *count += 1,
            None => {
                counters.streamed_by_type.insert(name.to_owned(), 1);
            }
        }
    }

    /// Escreve a entrada `stats` com os contadores desde a anterior e os zera (menos as sessões abertas).
    pub fn stats(&self, window: Duration) -> io::Result<()> {
        let counters = {
            let mut counters = self.counters();
            let open = counters.sessions_open;
            let taken = std::mem::take(&mut *counters);
            counters.sessions_open = open;
            taken
        };
        self.write(Entry {
            timestamp: String::new(),
            instance: self.instance,
            session: 0,
            event: Event::Stats,
            window_ms: Some(window.as_millis()),
            stats: Some(&counters),
            ..Entry::default()
        })
    }

    fn counters(&self) -> std::sync::MutexGuard<'_, Counters> {
        self.shared
            .counters
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn count(&self, entry: &Entry<'_>) {
        let mut counters = self.counters();
        match entry.event {
            Event::Received => {
                counters.received += 1;
                if entry.fallback_reason == Some(FallbackReason::UnknownRequest) {
                    counters.unanswered += 1;
                }
            }
            Event::Sent => {
                counters.sent += 1;
                let type_id = entry.message_type.unwrap_or("unknown");
                match counters.sent_by_type.get_mut(type_id) {
                    Some(count) => *count += 1,
                    None => {
                        counters.sent_by_type.insert(type_id.to_owned(), 1);
                    }
                }
            }
            Event::Error => counters.errors += 1,
            _ => {}
        }
    }

    /// Outra visão do mesmo destino em que cada entrada leva o número da instância (a partir de 1).
    pub fn for_instance(&self, instance: usize) -> Self {
        Self {
            shared: Arc::clone(&self.shared),
            instance: Some(instance),
        }
    }

    /// Outra visão do mesmo destino, sem instância: a de quem escreve os contadores de `--stats`.
    pub fn handle(&self) -> Self {
        Self {
            shared: Arc::clone(&self.shared),
            instance: None,
        }
    }

    /// A instância que escreve, quando o log é de uma frota.
    pub(crate) fn instance(&self) -> Option<usize> {
        self.instance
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
            instance: self.instance,
            session,
            event: Event::Received,
            message_type,
            hex: Some(Hex(bytes)),
            level: fidelity.map(|f| f.level),
            fallback_reason: fidelity.and_then(|f| f.fallback_reason),
            detail: fidelity.map(|_| "no recorded response for this request"),
            ..Entry::default()
        })
    }

    /// Como [`SessionLog::received`], com o estado da conversa antes e depois do pedido. Pedido que a política
    /// `strict` recusou vira o evento `refused`, sem nível.
    pub fn received_in_state(
        &self,
        session: u64,
        message_type: Option<&str>,
        bytes: &[u8],
        fidelity: Option<ResponseFidelity>,
        trace: &StateTrace,
    ) -> io::Result<()> {
        let refused = trace.refused;
        let detail = if refused {
            let reason = trace.deviation.map_or("", |kind| kind.as_str());
            Some(format!("refused by the strict state policy: {reason}"))
        } else {
            fidelity.map(|_| "no recorded response for this request".to_owned())
        };
        self.write(Entry {
            session,
            event: if refused { Event::Refused } else { Event::Received },
            message_type,
            hex: Some(Hex(bytes)),
            level: fidelity.map(|f| f.level),
            fallback_reason: fidelity.and_then(|f| f.fallback_reason),
            detail: detail.as_deref(),
            state_before: Some(&trace.before),
            state_after: Some(&trace.after),
            state_deviation: trace.deviation.map(|kind| kind.as_str()),
            ..Entry::default()
        })
    }

    /// Escrita que um gancho de comportamento recusou: o pedido chegou, nada foi guardado.
    pub fn refused_by_hook(
        &self,
        session: u64,
        message_type: Option<&str>,
        bytes: &[u8],
        reason: &str,
    ) -> io::Result<()> {
        let detail = format!("write refused by hook: {reason}");
        self.write(Entry {
            session,
            instance: self.instance,
            event: Event::Refused,
            message_type,
            hex: Some(Hex(bytes)),
            detail: Some(&detail),
            ..Entry::default()
        })
    }

    /// Ocorrência de um gancho que não é uma resposta enviada (mensagem suprimida, edição não aplicada).
    pub fn hook_note(&self, session: u64, message_type: &str, detail: &str) -> io::Result<()> {
        self.write(Entry {
            session,
            instance: self.instance,
            event: Event::Hook,
            message_type: Some(message_type),
            detail: Some(detail),
            ..Entry::default()
        })
    }

    /// Resumo de estado do fim da sessão: onde parou e quantos pedidos a máquina não esperava.
    pub fn state_summary(&self, session: u64, final_state: &str, deviations: u64) -> io::Result<()> {
        let detail = format!("final_state={final_state} state_deviations={deviations}");
        self.write(Entry {
            session,
            event: Event::Summary,
            detail: Some(&detail),
            state_after: Some(final_state),
            ..Entry::default()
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
            instance: self.instance,
            session,
            event: Event::Sent,
            message_type: Some(&response.type_id),
            hex: Some(Hex(&response.bytes)),
            level: Some(response.fidelity.level),
            fallback_reason: response.fidelity.fallback_reason,
            detail: Some(&detail),
            ..Entry::default()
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
            hex: Some(Hex(&response.bytes)),
            level: Some(response.fidelity.level),
            fallback_reason: response.fidelity.fallback_reason,
            detail: Some(&detail),
            ..Entry::default()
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
            ..Entry::default()
        })
    }

    /// Registra a nova discagem do papel cliente: `session` é a sessão que ela abrirá e `delay` a espera até lá.
    pub fn reconnect(&self, session: u64, delay: std::time::Duration) -> io::Result<()> {
        let detail = format!("redialing in {} ms", delay.as_millis());
        self.write(Entry {
            session,
            instance: self.instance,
            event: Event::Reconnect,
            detail: Some(&detail),
            ..Entry::default()
        })
    }

    /// Resumo do fim da sessão: pedidos sem gravação e mensagens espontâneas.
    pub fn summary(&self, session: u64, unknown_requests: u64, sent_unprompted: u64) -> io::Result<()> {
        {
            let mut counters = self.counters();
            counters.sessions_closed += 1;
            counters.sessions_open = counters.sessions_open.saturating_sub(1);
        }
        let detail = format!("unknown_requests={unknown_requests} sent_unprompted={sent_unprompted}");
        self.write(Entry {
            timestamp: String::new(),
            instance: self.instance,
            session,
            event: Event::Summary,
            message_type: None,
            hex: None,
            level: None,
            fallback_reason: None,
            detail: Some(&detail),
            ..Entry::default()
        })
    }

    pub fn sent(&self, session: u64, response: &Response) -> io::Result<()> {
        let detail = match (response.selection, response.rewrite_reason.as_deref()) {
            (Some(selection), Some(rewrite)) => Some(format!("{selection}; {rewrite}")),
            (Some(selection), None) => Some(selection.to_owned()),
            (None, rewrite) => rewrite.map(str::to_owned),
        };
        self.write(Entry {
            timestamp: String::new(),
            instance: self.instance,
            session,
            event: Event::Sent,
            message_type: Some(&response.type_id),
            hex: Some(Hex(&response.bytes)),
            level: Some(response.fidelity.level),
            fallback_reason: response.fidelity.fallback_reason,
            detail: detail.as_deref(),
            state_before: response.state_step.as_ref().map(|step| step.before.as_str()),
            state_after: response.state_step.as_ref().map(|step| step.after.as_str()),
            ..Entry::default()
        })
    }

    /// Pedido repetido dentro da janela de resposta: recebido e respondido de novo com os mesmos bytes (motivo
    /// `retransmission`).
    pub(crate) fn retransmission(&self, session: u64, request: &[u8], response: &Response) -> io::Result<()> {
        self.write(Entry {
            timestamp: String::new(),
            instance: self.instance,
            session,
            event: Event::Received,
            message_type: None,
            hex: Some(Hex(request)),
            level: None,
            fallback_reason: None,
            detail: Some(RETRANSMISSION),
            ..Entry::default()
        })?;
        self.write(Entry {
            timestamp: String::new(),
            instance: self.instance,
            session,
            event: Event::Sent,
            message_type: Some(&response.type_id),
            hex: Some(Hex(&response.bytes)),
            level: Some(response.fidelity.level),
            fallback_reason: response.fidelity.fallback_reason,
            detail: Some(RETRANSMISSION),
            ..Entry::default()
        })
    }

    /// Aviso da execução (`note: ...`), sem sessão.
    pub(crate) fn note(&self, detail: &str) -> io::Result<()> {
        self.write(Entry {
            timestamp: String::new(),
            instance: self.instance,
            session: 0,
            event: Event::Note,
            message_type: None,
            hex: None,
            level: None,
            fallback_reason: None,
            detail: Some(&format!("note: {detail}")),
            ..Entry::default()
        })
    }

    /// Falha que encerrou a sessão.
    pub fn error(&self, session: u64, detail: &str) -> io::Result<()> {
        self.write(Entry {
            timestamp: String::new(),
            instance: self.instance,
            session,
            event: Event::Error,
            message_type: None,
            hex: None,
            level: None,
            fallback_reason: None,
            detail: Some(detail),
            ..Entry::default()
        })
    }

    fn write(&self, mut entry: Entry<'_>) -> io::Result<()> {
        if entry.event != Event::Stats {
            self.count(&entry);
        }
        if !self.shared.detail.keeps(entry.event) {
            return Ok(());
        }
        entry.timestamp = format_utc((self.shared.clock)());
        let mut line = serde_json::to_string(&entry).map_err(io::Error::from)?;
        line.push('\n');
        let mut writer = self
            .shared
            .writer
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
