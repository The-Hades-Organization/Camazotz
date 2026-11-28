//! Relay em loopback: servidor e cliente locais, dados sintéticos gerados aqui.

use std::io::{self, Write};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use camazotz_capture::{
    Clock, DeviceRole, Direction, Record, RecordingReader, Relay, RelayConfig, RelayError, RelayReport,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

const TICK_NS: u64 = 1_000;

/// Destino de gravação que o teste consegue ler depois de o relay terminar.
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

/// Destino que sempre falha, para o caminho de erro da gravação.
struct FailingSink;

impl Write for FailingSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.len() > 10 {
            Err(io::Error::other("disk full"))
        } else {
            Ok(buf.len())
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn counting_clock() -> Clock {
    let next = Arc::new(AtomicU64::new(0));
    Arc::new(move || next.fetch_add(TICK_NS, Ordering::SeqCst) + TICK_NS)
}

struct Running {
    addr: SocketAddr,
    stop: oneshot::Sender<()>,
    task: JoinHandle<Result<RelayReport, RelayError>>,
    recording: SharedBuf,
}

impl Running {
    async fn finish(self) -> (RelayReport, Vec<Record>) {
        // Dá tempo de os blocos já repassados chegarem à fila de gravação antes de encerrar.
        tokio::time::sleep(Duration::from_millis(50)).await;
        self.stop.send(()).expect("relay still running");
        let report = self.task.await.expect("join").expect("relay ok");
        let bytes = self.recording.0.lock().expect("buffer").clone();
        let records = RecordingReader::new(bytes.as_slice())
            .expect("header")
            .collect::<Result<_, _>>()
            .expect("records");
        (report, records)
    }
}

async fn start(config: RelayConfig) -> Running {
    let recording = SharedBuf::default();
    let relay = Relay::bind(config, recording.clone())
        .await
        .expect("bind")
        .with_clock(counting_clock());
    let addr = relay.local_addr().expect("addr");
    let (stop, stopped) = oneshot::channel::<()>();
    let task = tokio::spawn(relay.run(async move {
        stopped.await.ok();
    }));
    Running {
        addr,
        stop,
        task,
        recording,
    }
}

fn loopback() -> SocketAddr {
    "127.0.0.1:0".parse().expect("addr")
}

/// Servidor de eco: devolve o que recebe; no EOF do cliente fecha também.
async fn echo_server() -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind(loopback()).await.expect("bind echo");
    let addr = listener.local_addr().expect("addr");
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    (addr, task)
}

async fn read_exactly(stream: &mut TcpStream, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    stream.read_exact(&mut out).await.expect("read");
    out
}

fn stream_of(records: &[Record], session: u64, direction: Direction) -> Vec<u8> {
    records
        .iter()
        .filter(|r| r.session == session && r.direction == direction)
        .flat_map(|r| r.payload.iter().copied())
        .collect()
}

#[tokio::test]
async fn given_server_role_when_client_sends_then_device_gets_it_unaltered_and_both_directions_are_recorded() {
    let (device, _echo) = echo_server().await;
    let relay = start(RelayConfig::new(DeviceRole::Server, loopback(), device)).await;

    let mut client = TcpStream::connect(relay.addr).await.expect("connect");
    client.write_all(b"ping").await.expect("write");
    assert_eq!(read_exactly(&mut client, 4).await, b"ping");
    drop(client);

    let (report, records) = relay.finish().await;
    assert_eq!(
        report,
        RelayReport {
            sessions_accepted: 1,
            ..RelayReport::default()
        }
    );
    assert_eq!(stream_of(&records, 1, Direction::ToDevice), b"ping");
    assert_eq!(stream_of(&records, 1, Direction::FromDevice), b"ping");
}

#[tokio::test]
async fn given_client_role_when_device_dials_in_then_its_bytes_are_from_device() {
    // O "servidor real" é o eco; o dispositivo é quem disca para o relay.
    let (server, _echo) = echo_server().await;
    let relay = start(RelayConfig::new(DeviceRole::Client, loopback(), server)).await;

    let mut device = TcpStream::connect(relay.addr).await.expect("connect");
    device.write_all(b"hello").await.expect("write");
    assert_eq!(read_exactly(&mut device, 5).await, b"hello");
    drop(device);

    let (_, records) = relay.finish().await;
    assert_eq!(stream_of(&records, 1, Direction::FromDevice), b"hello");
    assert_eq!(stream_of(&records, 1, Direction::ToDevice), b"hello");
    let first = records.first().expect("a record");
    assert_eq!(first.direction, Direction::FromDevice, "the dialer's bytes come first");
}

#[tokio::test]
async fn given_injected_clock_when_recording_then_timestamps_follow_the_clock_in_order() {
    let (device, _echo) = echo_server().await;
    let relay = start(RelayConfig::new(DeviceRole::Server, loopback(), device)).await;

    let mut client = TcpStream::connect(relay.addr).await.expect("connect");
    for _ in 0..3 {
        client.write_all(b"x").await.expect("write");
        read_exactly(&mut client, 1).await;
    }
    drop(client);

    let (_, records) = relay.finish().await;
    assert_eq!(records.len(), 6);
    assert!(
        records
            .iter()
            .all(|r| r.timestamp_ns % TICK_NS == 0 && r.timestamp_ns > 0)
    );
    assert!(records.windows(2).all(|w| w[0].timestamp_ns < w[1].timestamp_ns));
}

#[tokio::test]
async fn given_two_clients_when_connected_then_sessions_have_distinct_ids() {
    let (device, _echo) = echo_server().await;
    let relay = start(RelayConfig::new(DeviceRole::Server, loopback(), device)).await;

    let mut a = TcpStream::connect(relay.addr).await.expect("connect a");
    let mut b = TcpStream::connect(relay.addr).await.expect("connect b");
    a.write_all(b"AAAA").await.expect("write");
    b.write_all(b"BB").await.expect("write");
    assert_eq!(read_exactly(&mut a, 4).await, b"AAAA");
    assert_eq!(read_exactly(&mut b, 2).await, b"BB");
    drop((a, b));

    let (report, records) = relay.finish().await;
    assert_eq!(report.sessions_accepted, 2);
    let mut ids: Vec<u64> = records.iter().map(|r| r.session).collect();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids, vec![1, 2]);
    let lens: Vec<usize> = ids
        .iter()
        .map(|id| stream_of(&records, *id, Direction::ToDevice).len())
        .collect();
    assert_eq!(lens.iter().sum::<usize>(), 6);
}

#[tokio::test]
async fn given_payload_larger_than_a_block_when_relayed_then_it_arrives_intact_in_bounded_records() {
    let (device, _echo) = echo_server().await;
    let relay = start(RelayConfig::new(DeviceRole::Server, loopback(), device)).await;
    let payload: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();

    let (mut read_half, mut write_half) = TcpStream::connect(relay.addr).await.expect("connect").into_split();
    let to_send = payload.clone();
    let writer = tokio::spawn(async move { write_half.write_all(&to_send).await.expect("write") });
    let mut received = vec![0u8; payload.len()];
    read_half.read_exact(&mut received).await.expect("read");
    writer.await.expect("writer");
    assert_eq!(received, payload);
    drop(read_half);

    let (_, records) = relay.finish().await;
    assert!(records.iter().all(|r| r.payload.len() <= camazotz_capture::MAX_PAYLOAD));
    assert_eq!(stream_of(&records, 1, Direction::ToDevice), payload);
    assert_eq!(stream_of(&records, 1, Direction::FromDevice), payload);
}

#[tokio::test]
async fn given_client_half_close_when_device_replies_after_eof_then_reply_still_arrives() {
    // Dispositivo que só responde depois de ler até o fim do que o cliente mandou.
    let listener = TcpListener::bind(loopback()).await.expect("bind");
    let device = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut all = Vec::new();
        stream.read_to_end(&mut all).await.expect("read to end");
        stream
            .write_all(format!("got {}", all.len()).as_bytes())
            .await
            .expect("reply");
    });
    let relay = start(RelayConfig::new(DeviceRole::Server, loopback(), device)).await;

    let mut client = TcpStream::connect(relay.addr).await.expect("connect");
    client.write_all(b"12345").await.expect("write");
    client.shutdown().await.expect("half close");
    let mut reply = String::new();
    client.read_to_string(&mut reply).await.expect("read reply");
    assert_eq!(reply, "got 5");

    let (report, records) = relay.finish().await;
    assert_eq!(report.sessions_failed, 0);
    assert_eq!(stream_of(&records, 1, Direction::FromDevice), b"got 5");
}

#[tokio::test]
async fn given_unreachable_upstream_when_client_connects_then_session_fails_and_relay_keeps_serving() {
    // Porta que acabou de ser liberada: ninguém escuta nela.
    let dead = {
        let l = TcpListener::bind(loopback()).await.expect("bind");
        l.local_addr().expect("addr")
    };
    let relay = start(RelayConfig::new(DeviceRole::Server, loopback(), dead)).await;

    for _ in 0..2 {
        let mut client = TcpStream::connect(relay.addr).await.expect("connect");
        let mut buf = [0u8; 8];
        let n = client.read(&mut buf).await.unwrap_or(0);
        assert_eq!(n, 0, "the client is closed without data");
    }

    let (report, records) = relay.finish().await;
    assert_eq!(report.sessions_accepted, 2);
    assert_eq!(report.sessions_failed, 2);
    assert!(records.is_empty());
}

#[tokio::test]
async fn given_max_sessions_reached_when_another_connects_then_it_is_closed_and_counted() {
    let (device, _echo) = echo_server().await;
    let mut config = RelayConfig::new(DeviceRole::Server, loopback(), device);
    config.max_sessions = 1;
    let relay = start(config).await;

    let mut first = TcpStream::connect(relay.addr).await.expect("connect");
    first.write_all(b"a").await.expect("write");
    read_exactly(&mut first, 1).await;

    let mut second = TcpStream::connect(relay.addr).await.expect("connect");
    let mut buf = [0u8; 1];
    assert_eq!(second.read(&mut buf).await.unwrap_or(0), 0);

    drop((first, second));
    let (report, _) = relay.finish().await;
    assert_eq!(report.sessions_accepted, 1);
    assert_eq!(report.sessions_rejected, 1);
}

#[tokio::test]
async fn given_silent_session_when_idle_timeout_passes_then_it_is_closed_and_counted_as_failed() {
    let (device, _echo) = echo_server().await;
    let mut config = RelayConfig::new(DeviceRole::Server, loopback(), device);
    config.idle_timeout = Duration::from_millis(100);
    let relay = start(config).await;

    let mut client = TcpStream::connect(relay.addr).await.expect("connect");
    let mut buf = [0u8; 1];
    let n = tokio::time::timeout(Duration::from_secs(5), client.read(&mut buf))
        .await
        .expect("closed in time");
    assert_eq!(n.unwrap_or(0), 0);

    let (report, _) = relay.finish().await;
    assert_eq!(report.sessions_failed, 1);
}

#[tokio::test]
async fn given_zero_session_slots_when_binding_then_no_session_slots_error() {
    let mut config = RelayConfig::new(DeviceRole::Server, loopback(), loopback());
    config.max_sessions = 0;
    let result = Relay::bind(config, SharedBuf::default()).await;
    assert!(matches!(result, Err(RelayError::NoSessionSlots)));
}

#[tokio::test]
async fn given_listen_address_in_use_when_binding_then_bind_error() {
    let taken = TcpListener::bind(loopback()).await.expect("bind");
    let config = RelayConfig::new(DeviceRole::Server, taken.local_addr().expect("addr"), loopback());
    let result = Relay::bind(config, SharedBuf::default()).await;
    assert!(matches!(result, Err(RelayError::Bind(_))));
}

#[tokio::test]
async fn given_recording_destination_fails_when_traffic_flows_then_relay_stops_with_recording_error() {
    let (device, _echo) = echo_server().await;
    let relay = Relay::bind(RelayConfig::new(DeviceRole::Server, loopback(), device), FailingSink)
        .await
        .expect("bind");
    let addr = relay.local_addr().expect("addr");
    let task = tokio::spawn(relay.run(std::future::pending::<()>()));

    let mut client = TcpStream::connect(addr).await.expect("connect");
    client
        .write_all(b"data that does not fit the sink")
        .await
        .expect("write");

    let outcome = tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("stops in time")
        .expect("join");
    assert!(matches!(outcome, Err(RelayError::Recording(_))));
}
