//! Iniciativa do dispositivo em loopback: só o tipo marcado com `initiative` sai sem pedido.
//!
//! Protocolo sintético de `replay.rs`, com uma mensagem periódica `heartbeat` (0x91) além do `hello` (0x90).

use std::io::{self, Write};
use std::sync::{Arc, Mutex};
use std::time::{Duration, UNIX_EPOCH};

use camazotz_sim::{Options, Plan, RecordedMessage, Recording, SessionLog, Simulator};
use camazotz_spec::{
    Confidence, DeviceRole, Direction, Endianness, Field, Initiative, InitiativeBasis, MessageRole, MessageType,
    Opcode, Protocol, SemanticClass, Spec, Transport,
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

fn spec(mark_heartbeat: bool) -> Spec {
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
        message("heartbeat", 0x91, None, Vec::new()),
    ];
    if mark_heartbeat {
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

fn simulator(plan: Plan) -> (Simulator, SharedBuffer) {
    let buffer = SharedBuffer::default();
    let clock = Box::new(|| UNIX_EPOCH + Duration::from_secs(1_000_000_000));
    let log = SessionLog::new(Box::new(buffer.clone()), clock);
    (Simulator::new(plan, log, Options::default()), buffer)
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

/// Gravação de um dispositivo que disca: as respostas só existem depois dos pedidos do servidor.
fn answered_only_recording() -> Recording {
    Recording::new(vec![
        recorded(Direction::ClientToDevice, &ACK_REQUEST),
        recorded(Direction::DeviceToClient, &ACK_RESPONSE),
        recorded(Direction::ClientToDevice, &ECHO_REQUEST),
        recorded(Direction::DeviceToClient, &ECHO_RESPONSE),
    ])
    .unwrap()
}

#[tokio::test]
async fn a_dialing_device_waits_for_the_first_request_when_nothing_is_marked_as_initiative() {
    let plan = Plan::build(spec(false), &answered_only_recording()).unwrap();
    let (simulator, log) = simulator(plan);
    let (mut peer, dialing) = dial(simulator).await;

    assert_silent(&mut peer).await;
    peer.write_all(&ACK_REQUEST).await.unwrap();
    assert_eq!(read_exactly(&mut peer, ACK_RESPONSE.len()).await, ACK_RESPONSE);
    drop(peer);
    timeout(WAIT, dialing).await.unwrap().unwrap().unwrap();

    let entries = log.entries();
    assert_eq!(entries[0]["event"], "received");
    assert_eq!(entries[0]["message_type"], "ack-request");
    assert!(
        entries
            .iter()
            .all(|entry| entry["event"] != "sent" || entry.get("detail").is_none())
    );
}

#[tokio::test]
async fn an_unmarked_response_recorded_before_any_request_is_never_sent_on_its_own() {
    // A gravação começa com uma resposta sem pedido (enquadramento ruim): sem marca na spec, ela não sai sozinha.
    let mut messages = vec![recorded(Direction::DeviceToClient, &ACK_RESPONSE)];
    messages.extend(answered_only_recording().messages().iter().cloned());
    let plan = Plan::build(spec(false), &Recording::new(messages).unwrap()).unwrap();
    let (simulator, log) = simulator(plan);
    let (mut peer, dialing) = dial(simulator).await;

    assert_silent(&mut peer).await;
    drop(peer);
    timeout(WAIT, dialing).await.unwrap().unwrap().unwrap();
    assert!(log.entries().iter().all(|entry| entry["event"] != "sent"));
}

fn periodic_recording() -> Recording {
    let messages = vec![
        recorded(Direction::DeviceToClient, &HEARTBEAT),
        recorded(Direction::DeviceToClient, &HEARTBEAT),
        recorded(Direction::ClientToDevice, &ACK_REQUEST),
        recorded(Direction::DeviceToClient, &ACK_RESPONSE),
        recorded(Direction::DeviceToClient, &HEARTBEAT),
    ];
    let delays = [30, 30, 10, 10, 30].map(Duration::from_millis).to_vec();
    Recording::new(messages).unwrap().with_delays(delays).unwrap()
}

#[tokio::test]
async fn a_marked_periodic_message_is_sent_on_its_own_in_the_recorded_order_and_the_rest_waits_for_requests() {
    let plan = Plan::build(spec(true), &periodic_recording()).unwrap();
    let (simulator, log) = simulator(plan);
    let (mut peer, dialing) = dial(simulator).await;

    assert_eq!(read_exactly(&mut peer, HEARTBEAT.len()).await, HEARTBEAT);
    assert_eq!(read_exactly(&mut peer, HEARTBEAT.len()).await, HEARTBEAT);
    // A terceira ocorrência foi gravada depois do pedido: sem pedido ela espera.
    assert_silent(&mut peer).await;
    peer.write_all(&ACK_REQUEST).await.unwrap();
    assert_eq!(read_exactly(&mut peer, ACK_RESPONSE.len()).await, ACK_RESPONSE);
    assert_eq!(read_exactly(&mut peer, HEARTBEAT.len()).await, HEARTBEAT);
    drop(peer);
    timeout(WAIT, dialing).await.unwrap().unwrap().unwrap();

    let entries = log.entries();
    let unprompted: Vec<_> = entries
        .iter()
        .filter(|entry| {
            entry
                .get("detail")
                .is_some_and(|d| d.as_str().unwrap().starts_with("device-initiated"))
        })
        .collect();
    assert_eq!(unprompted.len(), 3);
    assert_eq!(unprompted[0]["message_type"], "heartbeat");
    assert_eq!(unprompted[0]["detail"], "device-initiated: unsolicited_repeated");
    let summary = entries.last().unwrap();
    assert_eq!(summary["event"], "summary");
    assert_eq!(summary["detail"], "unknown_requests=0 sent_unprompted=3");
}

#[tokio::test]
async fn a_request_without_a_recorded_exchange_gets_no_answer_and_is_logged_and_counted() {
    let plan = Plan::build(spec(false), &answered_only_recording()).unwrap();
    let (simulator, log) = simulator(plan);
    let (mut peer, dialing) = dial(simulator).await;

    peer.write_all(&STATUS_REQUEST).await.unwrap();
    assert_silent(&mut peer).await;
    drop(peer);
    timeout(WAIT, dialing).await.unwrap().unwrap().unwrap();

    let entries = log.entries();
    assert_eq!(entries[0]["event"], "received");
    assert_eq!(entries[0]["message_type"], "status-request");
    assert_eq!(entries[0]["hex"], "020000");
    assert_eq!(entries[0]["fallback_reason"], "unknown_request");
    assert_eq!(entries[0]["detail"], "no recorded response for this request");
    assert!(entries.iter().all(|entry| entry["event"] != "sent"));
    assert_eq!(
        entries.last().unwrap()["detail"],
        "unknown_requests=1 sent_unprompted=0"
    );
}
