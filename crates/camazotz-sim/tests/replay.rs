//! Simulador por replay em loopback, com especificação e gravação montadas aqui.
//!
//! Protocolo sintético: `[op:1][len:2 big-endian = bytes depois do campo][corpo]`. Pedidos 0x01 (eco), 0x02 (estado,
//! resposta com contador) e 0x03 (ack, um byte sem campo dinâmico); respostas são o pedido com o bit 0x80.

use std::io::{self, Write};
use std::sync::{Arc, Mutex};
use std::time::{Duration, UNIX_EPOCH};

use camazotz_sim::{
    DiffConfig, Expectation, Frame, LinkOptions, ListenConfig, Options, Plan, RecordedMessage, Recording,
    ResponseFraming, ScriptStep, SessionLog, SimError, Simulator, Target, run_acceptance, run_diff,
};
use camazotz_spec::{
    Confidence, DeviceRole, Direction, EchoRule, Endianness, FallbackReason, FidelityLevel, Field, FieldRule,
    Initiative, InitiativeBasis, MessageRole, MessageType, Opcode, Protocol, ResponseFidelity, SemanticClass, Spec,
    Transport,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::oneshot;
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(5);

const ECHO_REQUEST: [u8; 5] = [0x01, 0x00, 0x02, 0xaa, 0xbb];
const ECHO_RESPONSE: [u8; 5] = [0x81, 0x00, 0x02, 0xaa, 0xbb];
const STATUS_REQUEST: [u8; 3] = [0x02, 0x00, 0x00];
const ACK_REQUEST: [u8; 1] = [0x03];
const ACK_RESPONSE: [u8; 1] = [0x83];
const HELLO: [u8; 2] = [0x90, 0x05];

fn status_response(sequence: u8) -> [u8; 6] {
    [0x82, 0x00, 0x03, sequence, 0x11, 0x22]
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

fn spec(device_role: DeviceRole, transport: Transport) -> Spec {
    let mut spec = Spec::new(Protocol {
        name: "target-01".to_owned(),
        transport,
        device_role,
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
        message("hello", 0x90, None, Vec::new()),
    ];
    // O hello é a primeira mensagem da sessão: só por isso a especificação o marca como iniciativa do dispositivo.
    spec.messages.last_mut().unwrap().initiative = Some(Initiative {
        basis: InitiativeBasis::FirstOfSession,
        evidence: vec![0],
    });
    spec
}

fn recorded(direction: Direction, bytes: &[u8]) -> RecordedMessage {
    RecordedMessage {
        direction,
        bytes: bytes.to_vec(),
    }
}

fn exchange(request: &[u8], response: &[u8]) -> [RecordedMessage; 2] {
    [
        recorded(Direction::ClientToDevice, request),
        recorded(Direction::DeviceToClient, response),
    ]
}

fn recording(first_sequence: u8, second_sequence: u8, with_hello: bool) -> Recording {
    let mut messages = Vec::new();
    if with_hello {
        messages.push(recorded(Direction::DeviceToClient, &HELLO));
    }
    messages.extend(exchange(&ECHO_REQUEST, &ECHO_RESPONSE));
    messages.extend(exchange(&STATUS_REQUEST, &status_response(first_sequence)));
    messages.extend(exchange(&STATUS_REQUEST, &status_response(second_sequence)));
    messages.extend(exchange(&ACK_REQUEST, &ACK_RESPONSE));
    Recording::new(messages).unwrap()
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

fn default_plan(device_role: DeviceRole, with_hello: bool) -> Plan {
    Plan::build(spec(device_role, Transport::Tcp), &recording(1, 2, with_hello)).unwrap()
}

struct RunningServer {
    address: std::net::SocketAddr,
    stop: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<Result<(), SimError>>,
}

impl RunningServer {
    async fn stop(self) {
        self.stop.send(()).unwrap();
        timeout(WAIT, self.task).await.unwrap().unwrap().unwrap();
    }
}

async fn start_server(simulator: Simulator) -> RunningServer {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (stop, stopped) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        simulator
            .serve_tcp(listener, async {
                // O emissor solto também encerra o servidor; o resultado não importa.
                stopped.await.ok();
            })
            .await
    });
    RunningServer { address, stop, task }
}

async fn read_exactly(stream: &mut TcpStream, length: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; length];
    timeout(WAIT, stream.read_exact(&mut bytes)).await.unwrap().unwrap();
    bytes
}

#[tokio::test]
async fn server_replays_the_recorded_response_with_a_recomputed_size_at_dynamic_level() {
    let (simulator, log) = simulator(default_plan(DeviceRole::Server, false), Options::default());
    let server = start_server(simulator).await;
    let mut client = TcpStream::connect(server.address).await.unwrap();

    client.write_all(&ECHO_REQUEST).await.unwrap();
    assert_eq!(read_exactly(&mut client, ECHO_RESPONSE.len()).await, ECHO_RESPONSE);
    server.stop().await;

    let entries = log.entries();
    assert_eq!(entries[0]["event"], "received");
    assert_eq!(entries[0]["message_type"], "echo-request");
    assert_eq!(entries[0]["hex"], "010002aabb");
    assert_eq!(entries[0]["timestamp"], "2001-09-09T01:46:40.000Z");
    assert_eq!(entries[1]["event"], "sent");
    assert_eq!(entries[1]["message_type"], "echo-response");
    assert_eq!(entries[1]["level"], "dynamic_fields");
}

#[tokio::test]
async fn response_without_dynamic_fields_is_pure_replay() {
    let (simulator, log) = simulator(default_plan(DeviceRole::Server, false), Options::default());
    let server = start_server(simulator).await;
    let mut client = TcpStream::connect(server.address).await.unwrap();

    client.write_all(&ACK_REQUEST).await.unwrap();
    assert_eq!(read_exactly(&mut client, ACK_RESPONSE.len()).await, ACK_RESPONSE);
    server.stop().await;

    let sent = &log.entries()[1];
    assert_eq!(sent["level"], "replay");
    assert!(sent.get("fallback_reason").is_none());
}

#[tokio::test]
async fn counter_keeps_growing_past_the_recording() {
    let (simulator, _log) = simulator(default_plan(DeviceRole::Server, false), Options::default());
    let server = start_server(simulator).await;
    let mut client = TcpStream::connect(server.address).await.unwrap();

    for sequence in 1..=4 {
        client.write_all(&STATUS_REQUEST).await.unwrap();
        assert_eq!(read_exactly(&mut client, 6).await, status_response(sequence));
    }
    server.stop().await;
}

#[tokio::test]
async fn each_connection_starts_its_own_counter() {
    let (simulator, _log) = simulator(default_plan(DeviceRole::Server, false), Options::default());
    let server = start_server(simulator).await;
    let mut first = TcpStream::connect(server.address).await.unwrap();
    first.write_all(&STATUS_REQUEST).await.unwrap();
    assert_eq!(read_exactly(&mut first, 6).await, status_response(1));

    let mut second = TcpStream::connect(server.address).await.unwrap();
    second.write_all(&STATUS_REQUEST).await.unwrap();
    assert_eq!(read_exactly(&mut second, 6).await, status_response(1));
    server.stop().await;
}

#[tokio::test]
async fn pipelined_requests_in_one_write_are_answered_one_by_one() {
    let (simulator, _log) = simulator(default_plan(DeviceRole::Server, false), Options::default());
    let server = start_server(simulator).await;
    let mut client = TcpStream::connect(server.address).await.unwrap();

    let mut burst = ECHO_REQUEST.to_vec();
    burst.extend_from_slice(&ACK_REQUEST);
    client.write_all(&burst).await.unwrap();

    assert_eq!(read_exactly(&mut client, ECHO_RESPONSE.len()).await, ECHO_RESPONSE);
    assert_eq!(read_exactly(&mut client, ACK_RESPONSE.len()).await, ACK_RESPONSE);
    server.stop().await;
}

#[tokio::test]
async fn a_request_split_across_writes_is_answered_once_complete() {
    let (simulator, _log) = simulator(default_plan(DeviceRole::Server, false), Options::default());
    let server = start_server(simulator).await;
    let mut client = TcpStream::connect(server.address).await.unwrap();

    client.write_all(&ECHO_REQUEST[..2]).await.unwrap();
    client.flush().await.unwrap();
    client.write_all(&ECHO_REQUEST[2..]).await.unwrap();

    assert_eq!(read_exactly(&mut client, ECHO_RESPONSE.len()).await, ECHO_RESPONSE);
    server.stop().await;
}

#[tokio::test]
async fn known_type_without_a_recorded_request_gets_no_answer_and_the_session_goes_on() {
    let (simulator, log) = simulator(default_plan(DeviceRole::Server, false), Options::default());
    let server = start_server(simulator).await;
    let mut client = TcpStream::connect(server.address).await.unwrap();

    // Eco com corpo de 3 bytes: o tipo casa, mas nenhum pedido gravado tem este conteúdo.
    let unseen = [0x01, 0x00, 0x03, 0x01, 0x02, 0x03];
    let mut burst = unseen.to_vec();
    burst.extend_from_slice(&ACK_REQUEST);
    client.write_all(&burst).await.unwrap();

    assert_eq!(read_exactly(&mut client, ACK_RESPONSE.len()).await, ACK_RESPONSE);
    server.stop().await;

    let entries = log.entries();
    assert_eq!(entries[0]["message_type"], "echo-request");
    assert_eq!(entries[0]["level"], "replay");
    assert_eq!(entries[0]["fallback_reason"], "unknown_request");
    assert_eq!(entries[1]["event"], "received");
}

#[tokio::test]
async fn bytes_that_match_no_type_are_logged_as_an_unknown_request() {
    let (simulator, log) = simulator(default_plan(DeviceRole::Server, false), Options::default());
    let server = start_server(simulator).await;
    let mut client = TcpStream::connect(server.address).await.unwrap();

    client.write_all(&[0x7f, 0x01]).await.unwrap();
    client.shutdown().await.unwrap();
    let mut rest = Vec::new();
    timeout(WAIT, client.read_to_end(&mut rest)).await.unwrap().unwrap();
    server.stop().await;

    assert!(rest.is_empty());
    let entries = log.entries();
    assert_eq!(entries[0]["hex"], "7f01");
    assert!(entries[0].get("message_type").is_none());
    assert_eq!(entries[0]["fallback_reason"], "unknown_request");
}

#[tokio::test]
async fn a_peer_that_never_completes_a_message_is_cut_off_and_the_failure_is_logged() {
    let options = Options {
        max_message_bytes: 8,
        ..Options::default()
    };
    let (simulator, log) = simulator(default_plan(DeviceRole::Server, false), options);
    let server = start_server(simulator).await;
    let mut client = TcpStream::connect(server.address).await.unwrap();

    // Cabeçalho que promete 65535 bytes e depois mais bytes do que o teto.
    let mut flood = vec![0x01, 0xff, 0xff];
    flood.extend_from_slice(&[0u8; 17]);
    client.write_all(&flood).await.unwrap();
    let mut rest = Vec::new();
    timeout(WAIT, client.read_to_end(&mut rest)).await.unwrap().unwrap();
    server.stop().await;

    let last = log.entries().pop().unwrap();
    assert_eq!(last["event"], "error");
    assert!(last["detail"].as_str().unwrap().contains("more than 8 bytes"));
}

#[tokio::test]
async fn client_role_sends_the_recorded_opening_and_then_answers_requests() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (simulator, log) = simulator(default_plan(DeviceRole::Client, true), Options::default());
    let dialing = tokio::spawn(async move { simulator.dial_tcp(address).await });

    let (mut peer, _) = timeout(WAIT, listener.accept()).await.unwrap().unwrap();
    assert_eq!(read_exactly(&mut peer, HELLO.len()).await, HELLO);
    peer.write_all(&ACK_REQUEST).await.unwrap();
    assert_eq!(read_exactly(&mut peer, ACK_RESPONSE.len()).await, ACK_RESPONSE);
    drop(peer);

    timeout(WAIT, dialing).await.unwrap().unwrap().unwrap();
    let entries = log.entries();
    assert_eq!(entries[0]["event"], "sent");
    assert_eq!(entries[0]["message_type"], "hello");
}

#[tokio::test]
async fn udp_server_answers_each_datagram() {
    let plan = Plan::build(spec(DeviceRole::Server, Transport::Udp), &recording(1, 2, false)).unwrap();
    let (simulator, _log) = simulator(plan, Options::default());
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let (stop, stopped) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        simulator
            .serve_udp(socket, async {
                stopped.await.ok();
            })
            .await
    });

    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.send_to(&STATUS_REQUEST, address).await.unwrap();
    let mut buffer = [0u8; 64];
    let length = timeout(WAIT, client.recv(&mut buffer)).await.unwrap().unwrap();
    assert_eq!(&buffer[..length], status_response(1));

    stop.send(()).unwrap();
    timeout(WAIT, task).await.unwrap().unwrap().unwrap();
}

/// Servidor UDP em loopback sobre o plano gravado; o resultado é o endereço, o log e o que para o servidor.
async fn start_udp_server(plan: Plan) -> (std::net::SocketAddr, SharedBuffer, RunningServer) {
    let (simulator, log) = simulator(plan, Options::default());
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let (stop, stopped) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        simulator
            .serve_udp(socket, async {
                stopped.await.ok();
            })
            .await
    });
    (address, log, RunningServer { address, stop, task })
}

/// O servidor não abre a conversa: a gravação do papel servidor não tem hello, a do cliente tem.
fn udp_plan(device_role: DeviceRole) -> Plan {
    let with_hello = device_role == DeviceRole::Client;
    Plan::build(spec(device_role, Transport::Udp), &recording(1, 2, with_hello)).unwrap()
}

fn datagram_options() -> LinkOptions {
    let mut options = LinkOptions::new(ResponseFraming::Datagram);
    options.response_timeout = Duration::from_millis(500);
    options
}

async fn receive(socket: &UdpSocket) -> Vec<u8> {
    let mut buffer = [0u8; 64];
    let length = timeout(WAIT, socket.recv(&mut buffer)).await.unwrap().unwrap();
    buffer[..length].to_vec()
}

/// O mesmo plano UDP, com a resposta de estado ecoando um campo do pedido: o tipo passa a ter id de pedido ecoado.
fn udp_plan_with_echo() -> Plan {
    let mut spec = spec(DeviceRole::Server, Transport::Udp);
    let response = spec
        .messages
        .iter_mut()
        .find(|message| message.id == "status-response")
        .unwrap();
    response.fields[1].rule = Some(FieldRule::Echo(EchoRule { request_field: 0 }));
    Plan::build(spec, &recording(1, 2, false)).unwrap()
}

fn retransmissions(log: &SharedBuffer) -> usize {
    log.entries()
        .iter()
        .filter(|entry| entry["detail"] == "retransmission")
        .count()
}

#[tokio::test]
async fn udp_retransmitted_request_with_an_echoed_id_gets_the_same_bytes_and_is_logged_as_retransmission() {
    let (address, log, server) = start_udp_server(udp_plan_with_echo()).await;
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.connect(address).await.unwrap();

    client.send(&STATUS_REQUEST).await.unwrap();
    let first = receive(&client).await;
    // A retransmissão gravada chega 400 ms depois: dentro do piso de um segundo da janela.
    tokio::time::sleep(Duration::from_millis(400)).await;
    client.send(&STATUS_REQUEST).await.unwrap();
    let repeated = receive(&client).await;
    client.send(&STATUS_REQUEST).await.unwrap();
    let third = receive(&client).await;
    server.stop().await;

    assert_eq!(repeated, first, "a retransmission repeats the response bytes");
    assert_eq!(third, first, "a retransmission does not advance the counter");
    assert_eq!(
        retransmissions(&log),
        4,
        "two repeated requests, each logged as received and as sent"
    );
}

#[tokio::test]
async fn udp_identical_request_without_an_echoed_id_follows_the_rotation() {
    let (address, log, server) = start_udp_server(udp_plan(DeviceRole::Server)).await;
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.connect(address).await.unwrap();

    client.send(&STATUS_REQUEST).await.unwrap();
    assert_eq!(receive(&client).await, status_response(1));
    client.send(&STATUS_REQUEST).await.unwrap();
    assert_eq!(
        receive(&client).await,
        status_response(2),
        "the next recorded exchange answers"
    );
    server.stop().await;

    assert_eq!(retransmissions(&log), 0, "no echoed id, no retransmission");
}

#[tokio::test]
async fn udp_retransmit_option_overrides_the_window() {
    let options = Options {
        udp_retransmit: Some(Duration::from_millis(50)),
        ..Options::default()
    };
    let (simulator, log) = simulator(udp_plan_with_echo(), options);
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let (stop, stopped) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        simulator
            .serve_udp(socket, async {
                stopped.await.ok();
            })
            .await
    });
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.connect(address).await.unwrap();

    client.send(&STATUS_REQUEST).await.unwrap();
    receive(&client).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    client.send(&STATUS_REQUEST).await.unwrap();
    receive(&client).await;
    stop.send(()).unwrap();
    timeout(WAIT, task).await.unwrap().unwrap().unwrap();

    assert_eq!(retransmissions(&log), 0, "a repeat after the window is a new request");
}

#[tokio::test]
async fn udp_different_request_after_a_response_advances_the_counter() {
    let (address, _log, server) = start_udp_server(udp_plan(DeviceRole::Server)).await;
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.connect(address).await.unwrap();

    client.send(&STATUS_REQUEST).await.unwrap();
    assert_eq!(receive(&client).await, status_response(1));
    client.send(&ACK_REQUEST).await.unwrap();
    assert_eq!(receive(&client).await, ACK_RESPONSE);
    client.send(&STATUS_REQUEST).await.unwrap();
    assert_eq!(receive(&client).await, status_response(2));
    server.stop().await;
}

#[tokio::test]
async fn udp_accept_with_a_script_from_the_recording_completes() {
    let (address, _log, server) = start_udp_server(udp_plan(DeviceRole::Server)).await;
    let steps = vec![
        ScriptStep {
            request: ECHO_REQUEST.to_vec(),
            expect: Expectation::Response(ECHO_RESPONSE.to_vec()),
        },
        ScriptStep {
            request: STATUS_REQUEST.to_vec(),
            expect: Expectation::Response(status_response(1).to_vec()),
        },
        ScriptStep {
            request: ACK_REQUEST.to_vec(),
            expect: Expectation::Response(ACK_RESPONSE.to_vec()),
        },
    ];
    let target = Target {
        address,
        transport: Transport::Udp,
    };
    let report = run_acceptance(
        &spec(DeviceRole::Server, Transport::Udp),
        &steps,
        target,
        datagram_options(),
    )
    .await
    .unwrap();
    server.stop().await;

    assert!(report.completed, "{:?}", report.failures);
    assert_eq!((report.steps, report.passed), (3, 3));
}

#[tokio::test]
async fn udp_diff_between_two_simulators_is_fully_equivalent() {
    let (reference, _, first) = start_udp_server(udp_plan(DeviceRole::Server)).await;
    let (candidate, _, second) = start_udp_server(udp_plan(DeviceRole::Server)).await;
    let config = DiffConfig {
        reference: Target {
            address: reference,
            transport: Transport::Udp,
        },
        candidate: Target {
            address: candidate,
            transport: Transport::Udp,
        },
        options: datagram_options(),
    };
    let requests = vec![
        ECHO_REQUEST.to_vec(),
        STATUS_REQUEST.to_vec(),
        ACK_REQUEST.to_vec(),
        STATUS_REQUEST.to_vec(),
    ];
    let report = run_diff(&spec(DeviceRole::Server, Transport::Udp), &requests, &config)
        .await
        .unwrap();
    first.stop().await;
    second.stop().await;

    assert_eq!(report.equivalent_percent, Some(100.0));
}

#[tokio::test]
async fn udp_listen_diff_between_two_client_role_simulators_is_fully_equivalent() {
    let spec = spec(DeviceRole::Client, Transport::Udp);
    let loopback: std::net::SocketAddr = "127.0.0.1:0".parse().unwrap();
    let config = ListenConfig {
        reference: loopback,
        candidate: loopback,
        options: datagram_options(),
        accept_timeout: WAIT,
        allow_active: true,
    };
    let pair = config.bind(&spec).await.unwrap();
    let (reference, candidate) = pair.local_addrs().unwrap();

    let mut dialers = Vec::new();
    for address in [reference, candidate] {
        // O cliente simulado encerra depois deste silêncio, o que libera o teste logo após o último pedido.
        let options = Options {
            idle_timeout: Duration::from_millis(400),
            ..Options::default()
        };
        let (simulator, _log) = simulator(udp_plan(DeviceRole::Client), options);
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.connect(address).await.unwrap();
        dialers.push(tokio::spawn(async move { simulator.dial_udp(socket).await }));
    }
    let requests = vec![ECHO_REQUEST.to_vec(), STATUS_REQUEST.to_vec(), ACK_REQUEST.to_vec()];
    let outcome = timeout(WAIT, pair.run(&spec, &requests)).await.unwrap().unwrap();

    assert_eq!(outcome.report.equivalent_percent, Some(100.0));
    for dialer in dialers {
        timeout(WAIT, dialer).await.unwrap().unwrap().unwrap();
    }
}

#[test]
fn a_plan_that_reproduces_its_recording_is_accepted() {
    let plan = default_plan(DeviceRole::Server, false);
    assert!(plan.unreproduced_types().is_empty());
}

#[test]
fn a_counter_that_does_not_follow_one_rule_falls_back_to_replay_with_the_reason() {
    // Passo 4 entre as duas primeiras respostas; a terceira (6) quebra a regra e o plano não se reproduz.
    let mut messages = Vec::new();
    messages.extend(exchange(&STATUS_REQUEST, &status_response(1)));
    messages.extend(exchange(&STATUS_REQUEST, &status_response(5)));
    messages.extend(exchange(&STATUS_REQUEST, &status_response(6)));
    let recording = Recording::new(messages).unwrap();
    let plan = Plan::build(spec(DeviceRole::Server, Transport::Tcp), &recording).unwrap();

    assert_eq!(plan.unreproduced_types(), vec!["status-response"]);
    let mut state = plan.new_session();
    let response = plan.respond(&mut state, &STATUS_REQUEST).response.unwrap();
    assert_eq!(response.bytes, status_response(1));
    assert_eq!(
        response.fidelity,
        ResponseFidelity::fallback(FallbackReason::PlanDidNotReproduce)
    );
}

#[test]
fn a_type_that_declares_replay_in_the_specification_is_not_recomputed() {
    let mut spec = spec(DeviceRole::Server, Transport::Tcp);
    let status = spec
        .messages
        .iter_mut()
        .find(|message| message.id == "status-response")
        .unwrap();
    status.fidelity = Some(ResponseFidelity::at(FidelityLevel::Replay));
    let plan = Plan::build(spec, &recording(1, 2, false)).unwrap();

    let mut state = plan.new_session();
    let first = plan.respond(&mut state, &STATUS_REQUEST).response.unwrap();
    let second = plan.respond(&mut state, &STATUS_REQUEST).response.unwrap();
    assert_eq!(first.bytes, second.bytes);
    assert_eq!(second.fidelity, ResponseFidelity::at(FidelityLevel::Replay));
    assert!(plan.unreproduced_types().is_empty());
}

#[test]
fn a_recording_with_nothing_the_specification_recognises_has_nothing_to_replay() {
    let recording = Recording::new(vec![recorded(Direction::ClientToDevice, &[0x7f, 0x00])]).unwrap();
    let error = Plan::build(spec(DeviceRole::Server, Transport::Tcp), &recording).unwrap_err();
    assert!(matches!(error, SimError::NothingToReplay));
}

#[test]
fn an_invalid_specification_is_refused_when_the_plan_is_built() {
    let mut broken = spec(DeviceRole::Server, Transport::Tcp);
    broken.messages[1].responds_to = Some("missing".to_owned());
    let error = Plan::build(broken, &recording(1, 2, false)).unwrap_err();
    assert!(matches!(error, SimError::Spec(_)));
}

#[test]
fn framing_asks_for_more_bytes_until_the_size_field_is_known() {
    let plan = default_plan(DeviceRole::Server, false);
    assert_eq!(plan.next_frame(&[]), Frame::Incomplete);
    assert_eq!(plan.next_frame(&[0x01, 0x00]), Frame::Incomplete);
    assert_eq!(plan.next_frame(&ECHO_REQUEST[..4]), Frame::Incomplete);
    assert_eq!(plan.next_frame(&ECHO_REQUEST), Frame::Complete(5));
}

#[test]
fn framing_does_not_recognise_an_unknown_opcode() {
    let plan = default_plan(DeviceRole::Server, false);
    assert_eq!(plan.next_frame(&[0x7f, 0x00, 0x00]), Frame::Unrecognized);
}

#[test]
fn the_plan_answers_a_request_whose_counter_or_size_field_differs_from_the_recording() {
    let plan = default_plan(DeviceRole::Server, false);
    let mut state = plan.new_session();
    // Pedido de estado com o campo de tamanho diferente do gravado: o campo é dinâmico e não conta.
    let request = [0x02, 0x00, 0x07];
    let reply = plan.respond(&mut state, &request);
    assert_eq!(reply.request_type.as_deref(), Some("status-request"));
    assert_eq!(reply.response.unwrap().bytes, status_response(1));
}
