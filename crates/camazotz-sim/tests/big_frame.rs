//! Pedido grande partido em várias leituras, lixo antes de um quadro e reconexão no papel cliente, sobre um protocolo
//! sintético de texto: `01 | id+endpoint | 00 | endereço | 00 | código | 00 | caminho | 00 | corpo | 00 | 04`, sem campo
//! de tamanho utilizável (o corpo muda de largura de um pedido para outro).

use std::io::{self, Write};
use std::sync::{Arc, Mutex};
use std::time::{Duration, UNIX_EPOCH};

use camazotz_sim::{Options, Plan, RecordedMessage, Recording, SessionLog, Simulator};
use camazotz_spec::{
    Confidence, DeviceRole, Direction, Endianness, Field, MessageRole, MessageType, Protocol, SemanticClass, Spec,
    Transport, TypeKey,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(8);
const BIG_BODY_BYTES: usize = 9000;
const READ_RESPONSE: &[u8] = b"\x01R-read-response\x04";
const WRITE_RESPONSE: &[u8] = b"\x01R-write-response-longer\x04";

fn request(id: &str, code: &str, path: &str, body: &str) -> Vec<u8> {
    format!("\x01{id}ep\0addr\0{code}\0{path}\0{body}\0\x04").into_bytes()
}

fn big_write(id: &str) -> Vec<u8> {
    let body = format!("{{\"blob\":\"{}\"}}", "x".repeat(BIG_BODY_BYTES));
    request(id, "002", "/config/big", &body)
}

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

fn request_type(id: &str, code: &str) -> MessageType {
    MessageType {
        id: id.to_owned(),
        opcode: None,
        type_key: Some(TypeKey {
            index: 2,
            separator: 0,
            value: code.to_owned(),
        }),
        direction: Direction::ClientToDevice,
        role: MessageRole::Request,
        responds_to: None,
        responds_to_also: Vec::new(),
        answered_opcodes: Vec::new(),
        fidelity: None,
        segmentation: None,
        initiative: None,
        fields: vec![
            field("start", 0, 1, SemanticClass::Constant { value: vec![0x01] }),
            token("id", 1, 8, SemanticClass::Volatile),
            token(
                "address",
                10,
                4,
                SemanticClass::Constant {
                    value: b"addr".to_vec(),
                },
            ),
            token(
                "code",
                15,
                3,
                SemanticClass::Variants {
                    values: vec![code.as_bytes().to_vec()],
                },
            ),
            token("path", 19, 6, SemanticClass::Volatile),
            token("body", 26, 2, SemanticClass::Volatile),
            field("end", 29, 1, SemanticClass::Constant { value: vec![0x04] }),
        ],
    }
}

/// Token terminado por NUL: a largura é a da mensagem de referência (`request("a00001", "000", "/items", "{}")`).
fn token(name: &str, offset: usize, width: usize, semantics: SemanticClass) -> Field {
    Field {
        delimiter: Some(0),
        ..field(name, offset, width, semantics)
    }
}

fn response_type(id: &str, answers: &str, bytes: &[u8]) -> MessageType {
    MessageType {
        id: id.to_owned(),
        opcode: None,
        type_key: None,
        direction: Direction::DeviceToClient,
        role: MessageRole::Response,
        responds_to: Some(answers.to_owned()),
        responds_to_also: Vec::new(),
        answered_opcodes: Vec::new(),
        fidelity: None,
        segmentation: None,
        initiative: None,
        fields: vec![field(
            "all",
            0,
            bytes.len(),
            SemanticClass::Constant { value: bytes.to_vec() },
        )],
    }
}

fn plan(role: DeviceRole) -> Plan {
    let mut spec = Spec::new(Protocol {
        name: "target-01".to_owned(),
        transport: Transport::Tcp,
        device_role: role,
        port: None,
        decryption: None,
    });
    spec.messages = vec![
        request_type("read", "000"),
        response_type("read-response", "read", READ_RESPONSE),
        request_type("write", "002"),
        response_type("write-response", "write", WRITE_RESPONSE),
    ];
    let recorded = |direction, bytes: Vec<u8>| RecordedMessage { direction, bytes };
    let recording = Recording::new(vec![
        recorded(Direction::ClientToDevice, request("a00001", "000", "/items", "{}")),
        recorded(Direction::DeviceToClient, READ_RESPONSE.to_vec()),
        recorded(
            Direction::ClientToDevice,
            request("a00002", "002", "/config/x", "{\"v\":1}"),
        ),
        recorded(Direction::DeviceToClient, WRITE_RESPONSE.to_vec()),
        recorded(Direction::ClientToDevice, request("a00003", "000", "/status/1", "{}")),
        recorded(Direction::DeviceToClient, READ_RESPONSE.to_vec()),
    ])
    .unwrap();
    Plan::build(spec, &recording).unwrap()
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

    fn events(&self, event: &str) -> Vec<serde_json::Value> {
        self.entries()
            .into_iter()
            .filter(|entry| entry["event"] == event)
            .collect()
    }
}

fn simulator(role: DeviceRole, options: Options) -> (Simulator, SharedBuffer) {
    let buffer = SharedBuffer::default();
    let clock = Box::new(|| UNIX_EPOCH + Duration::from_secs(1_000_000_000));
    let log = SessionLog::new(Box::new(buffer.clone()), clock);
    (Simulator::new(plan(role), log, options), buffer)
}

async fn read_exactly(stream: &mut TcpStream, length: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; length];
    timeout(WAIT, stream.read_exact(&mut bytes)).await.unwrap().unwrap();
    bytes
}

/// Lê até o fluxo terminar em `tail`; devolve tudo o que chegou.
async fn read_until_ends_with(stream: &mut TcpStream, tail: &[u8]) -> Vec<u8> {
    let mut received = Vec::new();
    let mut chunk = [0u8; 256];
    while !received.ends_with(tail) {
        let read = timeout(WAIT, stream.read(&mut chunk)).await.unwrap().unwrap();
        assert!(read > 0, "the simulator closed the connection");
        received.extend_from_slice(&chunk[..read]);
    }
    received
}

async fn send_in_pieces(stream: &mut TcpStream, bytes: &[u8], piece: usize) {
    stream.set_nodelay(true).unwrap();
    for part in bytes.chunks(piece) {
        stream.write_all(part).await.unwrap();
    }
}

async fn serve(simulator: Simulator) -> (std::net::SocketAddr, oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (stop, stopped) = oneshot::channel::<()>();
    tokio::spawn(async move {
        simulator
            .serve_tcp(listener, async {
                stopped.await.ok();
            })
            .await
    });
    (address, stop)
}

async fn big_write_arrives_in_pieces(piece: usize) {
    let (simulator, log) = simulator(DeviceRole::Server, Options::default());
    let (address, _stop) = serve(simulator).await;
    let mut client = TcpStream::connect(address).await.unwrap();
    let traffic = [
        request("b00001", "000", "/items", "{}"),
        big_write("b00002"),
        request("b00003", "000", "/status/1", "{}"),
    ]
    .concat();
    assert!(traffic.len() > 8 * 1024);

    send_in_pieces(&mut client, &traffic, piece).await;

    let expected = [READ_RESPONSE, WRITE_RESPONSE, READ_RESPONSE].concat();
    assert_eq!(read_exactly(&mut client, expected.len()).await, expected);
    let received = log.events("received");
    let types: Vec<_> = received.iter().map(|entry| entry["message_type"].clone()).collect();
    assert_eq!(types, ["read", "write", "read"], "{received:?}");
    assert!(received.iter().all(|entry| entry.get("fallback_reason").is_none()));
}

#[tokio::test]
async fn given_a_big_write_in_one_byte_pieces_when_answering_then_it_and_the_next_requests_are_answered() {
    big_write_arrives_in_pieces(1).await;
}

#[tokio::test]
async fn given_a_big_write_in_seven_byte_pieces_when_answering_then_it_and_the_next_requests_are_answered() {
    big_write_arrives_in_pieces(7).await;
}

#[tokio::test]
async fn given_a_big_write_in_segment_sized_pieces_when_answering_then_it_and_the_next_requests_are_answered() {
    big_write_arrives_in_pieces(1460).await;
}

#[tokio::test]
async fn given_garbage_before_a_valid_frame_when_answering_then_the_frame_is_answered() {
    let (simulator, log) = simulator(DeviceRole::Server, Options::default());
    let (address, _stop) = serve(simulator).await;
    let mut client = TcpStream::connect(address).await.unwrap();
    let traffic = [b"~~garbage~~".to_vec(), request("c00001", "000", "/items", "{}")].concat();

    client.write_all(&traffic).await.unwrap();

    read_until_ends_with(&mut client, READ_RESPONSE).await;
    let received = log.events("received");
    let last = received.last().expect("a received entry");
    assert_eq!(last["message_type"], "read", "{received:?}");
}

#[tokio::test]
async fn given_a_frame_that_lost_its_end_when_the_next_one_arrives_then_the_next_is_answered() {
    let (simulator, _log) = simulator(DeviceRole::Server, Options::default());
    let (address, _stop) = serve(simulator).await;
    let mut client = TcpStream::connect(address).await.unwrap();
    let truncated = request("d00001", "002", "/config/x", "{\"v\":");
    let truncated = &truncated[..truncated.len() - 1];
    let traffic = [truncated.to_vec(), request("d00002", "000", "/items", "{}")].concat();

    client.write_all(&traffic).await.unwrap();

    read_until_ends_with(&mut client, READ_RESPONSE).await;
}

#[tokio::test]
async fn given_the_server_closes_the_connection_when_dialing_then_the_simulator_dials_again_and_answers() {
    let (simulator, log) = simulator(DeviceRole::Client, Options::default());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (stop, stopped) = oneshot::channel::<()>();
    let running = tokio::spawn(async move {
        simulator
            .run_tcp_client(
                address,
                async {
                    stopped.await.ok();
                },
                None,
            )
            .await
    });

    for round in 0..2 {
        let (mut server, _) = timeout(WAIT, listener.accept()).await.unwrap().unwrap();
        server
            .write_all(&request(&format!("e0000{round}"), "000", "/items", "{}"))
            .await
            .unwrap();
        assert_eq!(read_exactly(&mut server, READ_RESPONSE.len()).await, READ_RESPONSE);
    }

    stop.send(()).unwrap();
    timeout(WAIT, running).await.unwrap().unwrap().unwrap();
    assert_eq!(log.events("reconnect").len(), 1, "{:?}", log.entries());
}

#[tokio::test]
async fn given_no_reconnect_when_the_server_closes_then_the_client_ends() {
    let options = Options {
        reconnect: false,
        ..Options::default()
    };
    let (simulator, log) = simulator(DeviceRole::Client, options);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let running = tokio::spawn(async move { simulator.run_tcp_client(address, std::future::pending(), None).await });

    let (server, _) = timeout(WAIT, listener.accept()).await.unwrap().unwrap();
    drop(server);

    timeout(WAIT, running).await.unwrap().unwrap().unwrap();
    assert!(log.events("reconnect").is_empty());
}
