//! Tempo medido e eventos do script em loopback, com o protocolo sintético de `initiative.rs`: ritmo de uma mensagem
//! periódica, atraso de resposta, modo `none`, semente no log e mensagem injetada por script.

#![allow(dead_code)]

use std::io::{self, Write};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, UNIX_EPOCH};

use camazotz_sim::{EventScript, Options, Plan, RecordedMessage, Recording, SessionLog, Simulator, TimingMode};
use camazotz_spec::{
    Confidence, DeviceRole, Direction, DurationStats, Endianness, Field, Initiative, InitiativeBasis, MessageRole,
    MessageType, Opcode, Protocol, SemanticClass, Spec, TimingModel, Transport, TypeTiming,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(5);

const ECHO_REQUEST: [u8; 5] = [0x01, 0x00, 0x02, 0xaa, 0xbb];
const ECHO_RESPONSE: [u8; 5] = [0x81, 0x00, 0x02, 0xaa, 0xbb];
const STATUS_REQUEST: [u8; 3] = [0x02, 0x00, 0x00];
const ACK_REQUEST: [u8; 1] = [0x03];
const ACK_RESPONSE: [u8; 1] = [0x83];
const HEARTBEAT: [u8; 2] = [0x91, 0x07];
const SILENCE: Duration = Duration::from_millis(250);

fn field(name: &str, offset: usize, width: usize, semantics: SemanticClass) -> Field {
    Field {
        name: name.to_owned(),
        offset,
        width,
        endianness: Endianness::Big,
        semantics,
        confidence: Confidence::new(1.0).unwrap(),
        evidence: Vec::new(),
        rule: None,
        delimiter: None,
        width_from: None,
    }
}

fn message(id: &str, op: u64, request: Option<&str>, fields: Vec<Field>) -> MessageType {
    let is_request = request.is_none() && op < 0x80;
    MessageType {
        id: id.to_owned(),
        opcode: Some(Opcode {
            offset: 0,
            width: 1,
            endianness: Endianness::Big,
            mask: None,
            value: op,
        }),
        type_key: None,
        direction: if is_request {
            Direction::ClientToDevice
        } else {
            Direction::DeviceToClient
        },
        role: if is_request {
            MessageRole::Request
        } else {
            MessageRole::Response
        },
        responds_to: request.map(str::to_owned),
        responds_to_also: Vec::new(),
        answered_opcodes: Vec::new(),
        fidelity: None,
        segmentation: None,
        initiative: None,
        fields,
    }
}

fn length() -> Field {
    field("length", 1, 2, SemanticClass::Size)
}

fn spec(timing: TimingModel) -> Spec {
    let mut spec = Spec::new(Protocol {
        name: "target-01".to_owned(),
        transport: Transport::Tcp,
        device_role: DeviceRole::Client,
        port: None,
        decryption: None,
    });
    spec.messages = vec![
        message("echo-request", 0x01, None, vec![length()]),
        message("echo-response", 0x81, Some("echo-request"), vec![length()]),
        message("status-request", 0x02, None, vec![length()]),
        message(
            "status-response",
            0x82,
            Some("status-request"),
            vec![length(), field("sequence", 3, 1, SemanticClass::Counter)],
        ),
        message("ack-request", 0x03, None, Vec::new()),
        message("ack-response", 0x83, Some("ack-request"), Vec::new()),
        message(
            "heartbeat",
            0x91,
            None,
            vec![field("value", 1, 1, SemanticClass::Enumeration { values: vec![7, 9] })],
        ),
    ];
    spec.timing = Some(timing);
    {
        let heartbeat = spec
            .messages
            .iter_mut()
            .find(|message| message.id == "heartbeat")
            .unwrap();
        heartbeat.initiative = Some(Initiative {
            basis: InitiativeBasis::UnsolicitedRepeated,
            evidence: Vec::new(),
        });
    }
    spec
}

fn recorded(direction: Direction, bytes: &[u8]) -> RecordedMessage {
    RecordedMessage {
        direction,
        bytes: bytes.to_vec(),
    }
}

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

fn simulator(plan: Plan, options: Options) -> (Simulator, SharedBuffer) {
    let buffer = SharedBuffer::default();
    let clock = Box::new(|| UNIX_EPOCH + Duration::from_secs(1_000_000_000));
    let log = SessionLog::new(Box::new(buffer.clone()), clock);
    (Simulator::new(plan, log, options), buffer)
}

async fn read_exactly(stream: &mut TcpStream, length: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; length];
    timeout(WAIT, stream.read_exact(&mut bytes)).await.unwrap().unwrap();
    bytes
}

/// Nada chega ao peer durante `SILENCE`.
async fn assert_silent(stream: &mut TcpStream) {
    let mut byte = [0u8; 1];
    assert!(
        timeout(SILENCE, stream.read(&mut byte)).await.is_err(),
        "the simulator spoke first"
    );
}

/// O dispositivo disca; o servidor (o teste) escuta e devolve o lado aceito.
async fn dial(simulator: Simulator) -> (TcpStream, tokio::task::JoinHandle<Result<(), camazotz_sim::SimError>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let dialing = tokio::spawn(async move { simulator.dial_tcp(address).await });
    let (peer, _) = timeout(WAIT, listener.accept()).await.unwrap().unwrap();
    (peer, dialing)
}

fn stats(mean_ms: f64) -> DurationStats {
    DurationStats {
        samples: 10,
        mean_ms,
        stddev_ms: 0.0,
        min_ms: mean_ms,
        max_ms: mean_ms,
    }
}

fn model(heartbeat_ms: f64, ack_ms: f64) -> TimingModel {
    TimingModel {
        types: vec![
            TypeTiming {
                message: "heartbeat".to_owned(),
                interval: Some(stats(heartbeat_ms)),
                response_time: None,
            },
            TypeTiming {
                message: "ack-response".to_owned(),
                interval: None,
                response_time: Some(stats(ack_ms)),
            },
        ],
        idle_timeout: None,
        reconnect_delay: None,
    }
}

/// O heartbeat sai logo ao conectar; depois de um pedido de ack, a resposta vem em seguida.
fn recording() -> Recording {
    Recording::new(vec![
        recorded(Direction::DeviceToClient, &HEARTBEAT),
        recorded(Direction::ClientToDevice, &ACK_REQUEST),
        recorded(Direction::DeviceToClient, &ACK_RESPONSE),
    ])
    .unwrap()
}

fn options(timing: TimingMode, seed: Option<u64>) -> Options {
    Options {
        timing,
        seed,
        ..Options::default()
    }
}

#[tokio::test]
async fn a_periodic_message_goes_out_at_the_measured_rhythm() {
    let plan = Plan::build(spec(model(100.0, 0.0)), &recording()).unwrap();
    let (simulator, _log) = simulator(plan, options(TimingMode::Recorded, Some(1)));
    let (mut peer, dialing) = dial(simulator).await;

    let begin = Instant::now();
    let mut arrivals = Vec::new();
    for _ in 0..4 {
        assert_eq!(read_exactly(&mut peer, HEARTBEAT.len()).await, HEARTBEAT);
        arrivals.push(begin.elapsed());
    }
    drop(peer);
    timeout(WAIT, dialing).await.unwrap().unwrap().unwrap();

    // O primeiro pode sair já (recorded no início da conversa); os seguintes a cada ~100 ms.
    for pair in arrivals.windows(2).skip(1) {
        let gap = pair[1] - pair[0];
        assert!(
            gap >= Duration::from_millis(80) && gap <= Duration::from_millis(250),
            "{gap:?}"
        );
    }
    assert!(arrivals[3] >= Duration::from_millis(180), "{arrivals:?}");
}

#[tokio::test]
async fn the_response_waits_for_the_measured_response_time() {
    let plan = Plan::build(spec(model(100.0, 200.0)), &recording()).unwrap();
    let (simulator, _log) = simulator(plan, options(TimingMode::Recorded, Some(1)));
    let (mut peer, dialing) = dial(simulator).await;
    assert_eq!(read_exactly(&mut peer, HEARTBEAT.len()).await, HEARTBEAT);

    let begin = Instant::now();
    peer.write_all(&ACK_REQUEST).await.unwrap();
    assert_eq!(read_exactly(&mut peer, ACK_RESPONSE.len()).await, ACK_RESPONSE);
    assert!(begin.elapsed() >= Duration::from_millis(180), "{:?}", begin.elapsed());
    drop(peer);
    timeout(WAIT, dialing).await.unwrap().unwrap().unwrap();
}

#[tokio::test]
async fn timing_none_answers_at_once() {
    let plan = Plan::build(spec(model(100.0, 200.0)), &recording()).unwrap();
    let (simulator, _log) = simulator(plan, options(TimingMode::None, Some(1)));
    let (mut peer, dialing) = dial(simulator).await;
    assert_eq!(read_exactly(&mut peer, HEARTBEAT.len()).await, HEARTBEAT);

    let begin = Instant::now();
    peer.write_all(&ACK_REQUEST).await.unwrap();
    assert_eq!(read_exactly(&mut peer, ACK_RESPONSE.len()).await, ACK_RESPONSE);
    assert!(begin.elapsed() < Duration::from_millis(150), "{:?}", begin.elapsed());
    drop(peer);
    timeout(WAIT, dialing).await.unwrap().unwrap().unwrap();
}

async fn seed_entry(seed: Option<u64>) -> String {
    let plan = Plan::build(spec(model(100.0, 0.0)), &recording()).unwrap();
    let (simulator, log) = simulator(plan, options(TimingMode::Recorded, seed));
    let (mut peer, dialing) = dial(simulator).await;
    assert_eq!(read_exactly(&mut peer, HEARTBEAT.len()).await, HEARTBEAT);
    drop(peer);
    timeout(WAIT, dialing).await.unwrap().unwrap().unwrap();
    let entries = log.entries();
    let entry = entries
        .iter()
        .find(|entry| entry["event"] == "seed")
        .expect("seed entry");
    entry["detail"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn the_seed_is_logged_and_repeats_the_run() {
    let first = seed_entry(Some(42)).await;
    assert!(first.starts_with("seed=42 "), "{first}");
    assert_eq!(first, seed_entry(Some(42)).await);
    assert_ne!(first, seed_entry(Some(43)).await);
    // Sem semente, cada execução sorteia a sua.
    assert_ne!(seed_entry(None).await, seed_entry(None).await);
}

#[tokio::test]
async fn a_scripted_event_injects_a_message_with_the_replaced_field() {
    let plan = Plan::build(spec(model(100.0, 0.0)), &recording()).unwrap();
    let (simulator, log) = simulator(plan, options(TimingMode::Recorded, Some(1)));
    let script = EventScript::parse(
        "[[events]]\nat = \"150ms\"\nmessage = \"heartbeat\"\nfields = { value = 9 }\n",
        false,
    )
    .unwrap();
    let simulator = simulator.with_events(&script).unwrap();
    let (mut peer, dialing) = dial(simulator).await;

    assert_eq!(read_exactly(&mut peer, HEARTBEAT.len()).await, HEARTBEAT);
    assert_eq!(read_exactly(&mut peer, HEARTBEAT.len()).await, [0x91, 0x09]);
    drop(peer);
    timeout(WAIT, dialing).await.unwrap().unwrap().unwrap();
    assert!(
        log.entries()
            .iter()
            .any(|entry| entry["detail"].as_str().is_some_and(|d| d.contains("scripted event")))
    );
}

#[tokio::test]
async fn an_event_that_does_not_fit_the_spec_is_refused_before_the_session() {
    let plan = Plan::build(spec(model(100.0, 0.0)), &recording()).unwrap();
    let (simulator, _log) = simulator(plan, options(TimingMode::Recorded, Some(1)));
    for text in [
        "[[events]]\nat = \"1s\"\nmessage = \"nothing\"\n",
        "[[events]]\nat = \"1s\"\nmessage = \"heartbeat\"\nfields = { nope = 1 }\n",
        "[[events]]\nat = \"1s\"\nmessage = \"heartbeat\"\nfields = { value = 300 }\n",
        "[[events]]\nat = \"1s\"\nmessage = \"ack-request\"\n",
        "[[events]]\nmessage = \"heartbeat\"\n",
    ] {
        let script = EventScript::parse(text, false).unwrap();
        assert!(simulator.clone().with_events(&script).is_err(), "{text}");
    }
}
