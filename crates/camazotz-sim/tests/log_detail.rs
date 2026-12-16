//! Detalhe do log de sessão e contadores de `--stats`: o que o detalhe deixa de fora continua contado.

use std::io::{self, Write};
use std::sync::{Arc, Mutex};
use std::time::{Duration, UNIX_EPOCH};

use camazotz_sim::{LogDetail, Response, SessionLog};
use camazotz_spec::{FallbackReason, FidelityLevel, ResponseFidelity};

#[derive(Clone, Default)]
struct SharedBuffer(Arc<Mutex<Vec<u8>>>);

impl Write for SharedBuffer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl SharedBuffer {
    fn entries(&self) -> Vec<serde_json::Value> {
        let text = String::from_utf8(self.0.lock().unwrap().clone()).unwrap();
        text.lines().map(|line| serde_json::from_str(line).unwrap()).collect()
    }
}

fn log(detail: LogDetail) -> (SessionLog, SharedBuffer) {
    let buffer = SharedBuffer::default();
    let clock = Box::new(|| UNIX_EPOCH + Duration::from_secs(1_000_000_000));
    (
        SessionLog::new(Box::new(buffer.clone()), clock).with_detail(detail),
        buffer,
    )
}

fn response(type_id: &str) -> Response {
    Response {
        type_id: type_id.to_owned(),
        bytes: b"ok".to_vec(),
        fidelity: ResponseFidelity::at(FidelityLevel::Replay),
        rewrite_reason: None,
        selection: None,
        state_step: None,
    }
}

/// Uma sessão de uma instância com dois pedidos respondidos, um sem resposta, e o fim.
fn traffic(log: &SessionLog) {
    let view = log.for_instance(1);
    view.received(1, Some("get"), b"G", None).unwrap();
    view.sent(1, &response("answer")).unwrap();
    view.received(1, Some("get"), b"G", None).unwrap();
    view.sent(1, &response("answer")).unwrap();
    view.received(
        1,
        None,
        b"?",
        Some(ResponseFidelity::fallback(FallbackReason::UnknownRequest)),
    )
    .unwrap();
    view.error(1, "connection reset").unwrap();
    view.summary(1, 1, 0).unwrap();
}

#[test]
fn full_detail_keeps_every_message() {
    let (log, buffer) = log(LogDetail::Full);
    traffic(&log);
    let events: Vec<String> = buffer
        .entries()
        .iter()
        .map(|entry| entry["event"].to_string())
        .collect();
    assert_eq!(events.iter().filter(|event| *event == "\"received\"").count(), 3);
    assert_eq!(events.iter().filter(|event| *event == "\"sent\"").count(), 2);
}

#[test]
fn sessions_detail_drops_the_messages_and_keeps_the_session_end() {
    let (log, buffer) = log(LogDetail::Sessions);
    traffic(&log);
    let events: Vec<String> = buffer
        .entries()
        .iter()
        .map(|entry| entry["event"].to_string())
        .collect();
    assert_eq!(events, ["\"error\"", "\"summary\""]);
}

#[test]
fn errors_detail_keeps_only_errors_and_the_stats_count_everything() {
    let (log, buffer) = log(LogDetail::Errors);
    traffic(&log);
    log.handle().stats(Duration::from_secs(10)).unwrap();
    let entries = buffer.entries();
    assert_eq!(entries.len(), 2, "{entries:?}");
    assert_eq!(entries[0]["event"], "error");
    let stats = &entries[1];
    assert_eq!(stats["event"], "stats");
    assert_eq!(stats["window_ms"], 10_000);
    assert_eq!(stats["stats"]["received"], 3);
    assert_eq!(stats["stats"]["sent"], 2);
    assert_eq!(stats["stats"]["unanswered"], 1);
    assert_eq!(stats["stats"]["errors"], 1);
    assert_eq!(stats["stats"]["sessions_closed"], 1);
    assert_eq!(stats["stats"]["sent_by_type"]["answer"], 2);
}

#[test]
fn stats_reset_each_window_but_keep_the_open_sessions() {
    let (log, buffer) = log(LogDetail::Errors);
    let view = log.for_instance(1);
    view.received(1, Some("get"), b"G", None).unwrap();
    log.stats(Duration::from_secs(1)).unwrap();
    log.stats(Duration::from_secs(1)).unwrap();
    let entries = buffer.entries();
    assert_eq!(entries[0]["stats"]["received"], 1);
    assert_eq!(entries[1]["stats"]["received"], 0);
}
