//! Relay UDP em loopback: dispositivo de eco local, datagramas sintéticos gerados aqui.

use std::io::{self, Write};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use camazotz_capture::{
    Clock, DeviceRole, Direction, Record, RecordingReader, RecordingTransport, Relay, RelayConfig, RelayError,
    RelayReport,
};
use tokio::net::UdpSocket;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

const TICK_NS: u64 = 1_000;
const REPLY_WAIT: Duration = Duration::from_secs(5);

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

fn counting_clock() -> Clock {
    let next = Arc::new(AtomicU64::new(0));
    Arc::new(move || next.fetch_add(TICK_NS, Ordering::SeqCst) + TICK_NS)
}

fn loopback() -> SocketAddr {
    "127.0.0.1:0".parse().expect("addr")
}

struct Running {
    addr: SocketAddr,
    stop: oneshot::Sender<()>,
    task: JoinHandle<Result<RelayReport, RelayError>>,
    recording: SharedBuf,
}

struct Recorded {
    report: RelayReport,
    transport: RecordingTransport,
    records: Vec<Record>,
}

impl Recorded {
    /// Números de sessão distintos, em ordem de aparição.
    fn sessions(&self) -> Vec<u64> {
        let mut seen = Vec::new();
        for record in &self.records {
            if !seen.contains(&record.session) {
                seen.push(record.session);
            }
        }
        seen
    }
}

impl Running {
    async fn finish(self) -> Recorded {
        // Dá tempo de os datagramas já repassados chegarem à fila de gravação antes de encerrar.
        tokio::time::sleep(Duration::from_millis(100)).await;
        self.stop.send(()).expect("relay still running");
        let report = self.task.await.expect("join").expect("relay ok");
        let bytes = self.recording.0.lock().expect("buffer").clone();
        let mut reader = RecordingReader::new(bytes.as_slice()).expect("header");
        let transport = reader.transport();
        let records = reader.by_ref().collect::<Result<_, _>>().expect("records");
        Recorded {
            report,
            transport,
            records,
        }
    }
}

async fn start(upstream: SocketAddr, tune: impl FnOnce(&mut RelayConfig)) -> Running {
    let mut config = RelayConfig::new(DeviceRole::Server, loopback(), upstream);
    config.transport = RecordingTransport::Udp;
    tune(&mut config);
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

/// Dispositivo UDP de eco: devolve cada datagrama ao endereço de que veio.
async fn echo_device() -> (SocketAddr, JoinHandle<()>) {
    let socket = UdpSocket::bind(loopback()).await.expect("bind echo");
    let addr = socket.local_addr().expect("addr");
    let task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((len, from)) = socket.recv_from(&mut buf).await {
            if socket.send_to(&buf[..len], from).await.is_err() {
                return;
            }
        }
    });
    (addr, task)
}

/// Manda `payload` pelo relay e espera o eco.
async fn round_trip(client: &UdpSocket, relay: SocketAddr, payload: &[u8]) -> Vec<u8> {
    client.send_to(payload, relay).await.expect("send");
    let mut buf = [0u8; 2048];
    let (len, _) = tokio::time::timeout(REPLY_WAIT, client.recv_from(&mut buf))
        .await
        .expect("reply in time")
        .expect("recv");
    buf[..len].to_vec()
}

fn payload_number(index: u8) -> Vec<u8> {
    vec![0xA0, index, index.wrapping_mul(7), 0x00, 0xFF]
}

#[tokio::test]
async fn given_twenty_datagrams_when_relayed_then_the_recording_holds_forty_records_in_one_session() {
    let (device, echo) = echo_device().await;
    let relay = start(device, |_| {}).await;
    let client = UdpSocket::bind(loopback()).await.expect("bind client");

    for index in 0..20 {
        let payload = payload_number(index);
        assert_eq!(round_trip(&client, relay.addr, &payload).await, payload);
    }
    let recorded = relay.finish().await;
    echo.abort();

    assert_eq!(recorded.transport, RecordingTransport::Udp);
    assert_eq!(recorded.records.len(), 40);
    assert_eq!(recorded.sessions().len(), 1);
    assert_eq!(recorded.report.sessions_accepted, 1);
    assert_eq!(recorded.report.sessions_failed, 0);
}

#[tokio::test]
async fn given_a_datagram_when_relayed_then_each_record_is_one_datagram_in_its_direction() {
    let (device, echo) = echo_device().await;
    let relay = start(device, |_| {}).await;
    let client = UdpSocket::bind(loopback()).await.expect("bind client");

    let payload = payload_number(3);
    round_trip(&client, relay.addr, &payload).await;
    let recorded = relay.finish().await;
    echo.abort();

    let shape: Vec<_> = recorded
        .records
        .iter()
        .map(|r| (r.direction, r.payload.clone()))
        .collect();
    assert_eq!(
        shape,
        vec![(Direction::ToDevice, payload.clone()), (Direction::FromDevice, payload)]
    );
}

#[tokio::test]
async fn given_silence_above_the_udp_idle_when_the_peer_returns_then_a_new_session_opens() {
    let (device, echo) = echo_device().await;
    let relay = start(device, |config| config.udp_idle_timeout = Duration::from_millis(150)).await;
    let client = UdpSocket::bind(loopback()).await.expect("bind client");

    round_trip(&client, relay.addr, &payload_number(1)).await;
    tokio::time::sleep(Duration::from_millis(600)).await;
    round_trip(&client, relay.addr, &payload_number(2)).await;
    let recorded = relay.finish().await;
    echo.abort();

    assert_eq!(recorded.sessions().len(), 2);
    assert_eq!(recorded.report.sessions_accepted, 2);
    assert_eq!(
        recorded.report.sessions_failed, 0,
        "an idle end is normal, not a failure"
    );
}

#[tokio::test]
async fn given_two_peers_when_relayed_then_each_gets_its_own_session_and_its_own_reply() {
    let (device, echo) = echo_device().await;
    let relay = start(device, |_| {}).await;
    let first = UdpSocket::bind(loopback()).await.expect("bind first");
    let second = UdpSocket::bind(loopback()).await.expect("bind second");

    assert_eq!(round_trip(&first, relay.addr, b"one").await, b"one");
    assert_eq!(round_trip(&second, relay.addr, b"two").await, b"two");
    let recorded = relay.finish().await;
    echo.abort();

    assert_eq!(recorded.sessions().len(), 2);
    assert_eq!(recorded.report.sessions_accepted, 2);
}

#[tokio::test]
async fn given_more_peers_than_max_sessions_when_relayed_then_the_extra_peer_is_rejected() {
    let (device, echo) = echo_device().await;
    let relay = start(device, |config| config.max_sessions = 1).await;
    let first = UdpSocket::bind(loopback()).await.expect("bind first");
    let second = UdpSocket::bind(loopback()).await.expect("bind second");

    round_trip(&first, relay.addr, b"kept").await;
    second.send_to(b"dropped", relay.addr).await.expect("send");
    let recorded = relay.finish().await;
    echo.abort();

    assert_eq!(recorded.report.sessions_accepted, 1);
    assert_eq!(recorded.report.sessions_rejected, 1);
    assert!(recorded.records.iter().all(|record| record.payload != b"dropped"));
}
