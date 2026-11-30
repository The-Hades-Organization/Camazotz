//! Marcas de ação: relay em loopback com canal de controle, formato v1 ainda lido, validação de nomes.
#![cfg(unix)]

use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use camazotz_capture::{
    ActionSpan, Clock, ControlCommand, ControlError, DeviceRole, Direction, Entry, Mark, Record, RecordingError,
    RecordingReader, RecordingWriter, Relay, RelayConfig, action_names, action_spans, send_command,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

const TICK_NS: u64 = 1_000;
/// Posição do byte de versão no cabeçalho da gravação (depois dos 8 bytes de assinatura).
const VERSION_OFFSET: usize = 8;
/// Posição do byte de transporte, que só existe a partir da versão 3.
const TRANSPORT_OFFSET: usize = 10;

/// Reescreve o arquivo como versão 1: troca a versão e tira o byte de transporte, que a versão 1 não tem.
fn as_version_1(mut bytes: Vec<u8>) -> Vec<u8> {
    bytes[VERSION_OFFSET] = 1;
    bytes.remove(TRANSPORT_OFFSET);
    bytes
}

#[derive(Clone, Default)]
struct SharedBuf(Arc<Mutex<Vec<u8>>>);

impl Write for SharedBuf {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().expect("buffer").extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn counting_clock() -> Clock {
    let next = Arc::new(AtomicU64::new(0));
    Arc::new(move || next.fetch_add(TICK_NS, Ordering::SeqCst) + TICK_NS)
}

fn loopback() -> SocketAddr {
    "127.0.0.1:0".parse().expect("addr")
}

/// Caminho de socket único por teste, num diretório temporário do processo.
fn socket_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("cmz-labels-{}-{name}.sock", std::process::id()))
}

async fn echo_server() -> SocketAddr {
    let listener = TcpListener::bind(loopback()).await.expect("bind echo");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                while let Ok(n) = stream.read(&mut buf).await {
                    if n == 0 || stream.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

async fn wait_for_socket(path: &Path) {
    for _ in 0..200 {
        if path.exists() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("control socket never appeared");
}

async fn echo_roundtrip(client: &mut TcpStream, payload: &[u8]) {
    client.write_all(payload).await.expect("write");
    let mut back = vec![0u8; payload.len()];
    client.read_exact(&mut back).await.expect("read");
    assert_eq!(back, payload);
}

#[tokio::test]
async fn given_a_running_relay_when_two_marks_are_sent_then_the_recording_has_two_labelled_spans() {
    let device = echo_server().await;
    let control = socket_path("two-marks");
    let recording = SharedBuf::default();
    let mut config = RelayConfig::new(DeviceRole::Server, loopback(), device);
    config.control = Some(control.clone());
    let relay = Relay::bind(config, recording.clone())
        .await
        .expect("bind")
        .with_clock(counting_clock());
    let addr = relay.local_addr().expect("addr");
    let (stop, stopped) = oneshot::channel::<()>();
    let task = tokio::spawn(relay.run(async move {
        stopped.await.ok();
    }));
    wait_for_socket(&control).await;

    let mut client = TcpStream::connect(addr).await.expect("connect");
    echo_roundtrip(&mut client, b"idle").await;
    send_command(&control, &ControlCommand::Mark("login".into()))
        .await
        .expect("first mark");
    echo_roundtrip(&mut client, b"user=a").await;
    send_command(&control, &ControlCommand::Mark("logout".into()))
        .await
        .expect("second mark");
    echo_roundtrip(&mut client, b"bye").await;
    send_command(&control, &ControlCommand::End).await.expect("end");
    drop(client);

    tokio::time::sleep(Duration::from_millis(50)).await;
    stop.send(()).expect("relay running");
    task.await.expect("join").expect("relay ok");
    assert!(!control.exists(), "the control socket must be removed on shutdown");

    let bytes = recording.0.lock().expect("buffer").clone();
    let spans = action_spans(RecordingReader::new(bytes.as_slice()).expect("header")).expect("spans");
    assert_eq!(action_names(&spans), ["login", "logout"]);
    // cada ação viu o próprio tráfego: ida e volta do eco
    assert_eq!(spans.iter().map(|s| s.records).collect::<Vec<_>>(), [2, 2]);
    assert!(spans.iter().all(|s| s.end_ns.is_some()));
}

#[tokio::test]
async fn given_a_recording_with_marks_when_read_as_records_then_marks_are_skipped() {
    let mut writer = RecordingWriter::new(Vec::new(), DeviceRole::Server).expect("writer");
    writer
        .write_mark(&Mark {
            timestamp_ns: 10,
            action: Some("a".into()),
        })
        .expect("mark");
    writer
        .write_record(&Record {
            session: 1,
            timestamp_ns: 20,
            direction: Direction::ToDevice,
            payload: b"x".to_vec(),
        })
        .expect("record");
    let bytes = writer.into_inner();

    let records: Vec<_> = RecordingReader::new(bytes.as_slice())
        .expect("header")
        .collect::<Result<_, _>>()
        .expect("records");
    assert_eq!(records.len(), 1);
}

#[test]
fn given_a_version_1_recording_when_read_then_it_loads_without_marks() {
    let mut writer = RecordingWriter::new(Vec::new(), DeviceRole::Client).expect("writer");
    writer
        .write_record(&Record {
            session: 1,
            timestamp_ns: 5,
            direction: Direction::FromDevice,
            payload: b"old".to_vec(),
        })
        .expect("record");
    let bytes = as_version_1(writer.into_inner());

    let reader = RecordingReader::new(bytes.as_slice()).expect("v1 header");
    assert_eq!(reader.version(), 1);
    let spans: Vec<ActionSpan> = action_spans(reader).expect("spans");
    assert!(spans.is_empty());
}

#[test]
fn given_a_mark_in_a_version_1_recording_when_read_then_the_direction_is_rejected() {
    let mut writer = RecordingWriter::new(Vec::new(), DeviceRole::Server).expect("writer");
    writer
        .write_mark(&Mark {
            timestamp_ns: 1,
            action: Some("a".into()),
        })
        .expect("mark");
    let bytes = as_version_1(writer.into_inner());

    let mut reader = RecordingReader::new(bytes.as_slice()).expect("header");
    assert!(matches!(reader.next_entry(), Err(RecordingError::BadDirection(2))));
}

#[test]
fn given_an_unknown_version_when_opened_then_it_is_rejected() {
    let writer = RecordingWriter::new(Vec::new(), DeviceRole::Server).expect("writer");
    let mut bytes = writer.into_inner();
    bytes[VERSION_OFFSET] = 99;
    assert!(RecordingReader::new(bytes.as_slice()).is_err());
}

#[test]
fn given_an_empty_mark_name_when_written_then_it_closes_the_open_action() {
    let mut writer = RecordingWriter::new(Vec::new(), DeviceRole::Server).expect("writer");
    writer
        .write_mark(&Mark {
            timestamp_ns: 1,
            action: Some("a".into()),
        })
        .expect("open");
    writer
        .write_mark(&Mark {
            timestamp_ns: 2,
            action: None,
        })
        .expect("close");
    let bytes = writer.into_inner();

    let mut reader = RecordingReader::new(bytes.as_slice()).expect("header");
    let mut marks = Vec::new();
    while let Some(entry) = reader.next_entry().expect("entry") {
        if let Entry::Mark(m) = entry {
            marks.push(m.action);
        }
    }
    assert_eq!(marks, [Some("a".to_string()), None]);
}

#[tokio::test]
async fn given_invalid_action_names_when_sent_then_they_are_refused_before_connecting() {
    let missing = socket_path("never-bound");
    for bad in ["", "tab\there", &"x".repeat(300)] {
        let result = send_command(&missing, &ControlCommand::Mark(bad.to_string())).await;
        assert!(matches!(result, Err(ControlError::InvalidAction(_))), "{bad:?}");
    }
}

#[tokio::test]
async fn given_no_relay_when_a_mark_is_sent_then_the_error_is_a_connect_failure() {
    let missing = socket_path("no-relay");
    let result = send_command(&missing, &ControlCommand::Mark("login".into())).await;
    assert!(matches!(result, Err(ControlError::Connect(..))));
}
