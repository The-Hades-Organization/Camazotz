//! `diff` em modo de escuta: dois dispositivos sintéticos discam para o servidor (o `diff`) em loopback.

use std::net::SocketAddr;
use std::time::Duration;

use camazotz_sim::{DiffError, DiffReport, DivergenceKind, LinkOptions, ListenConfig, ResponseFraming};
use camazotz_spec::{
    Confidence, CounterRule, DeviceRole, Direction, EchoRule, Endianness, Field, FieldRule, MessageRole, MessageType,
    Opcode, Protocol, SemanticClass, Spec, Transport,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::task::JoinHandle;

const REQUEST_LEN: usize = 4;
const RESPONSE_LEN: usize = 5;
const WRONG_ECHO: &[u8] = b"000";

fn field(name: &str, offset: usize, width: usize, semantics: SemanticClass, rule: Option<FieldRule>) -> Field {
    Field {
        name: name.to_string(),
        offset,
        width,
        endianness: Endianness::Big,
        semantics,
        confidence: Confidence::new(1.0).expect("valid confidence"),
        evidence: vec![0],
        rule,
        delimiter: None,
        width_from: None,
    }
}

fn message(id: &str, role: MessageRole, kind: u8, fields: Vec<Field>) -> MessageType {
    let request = role == MessageRole::Request;
    MessageType {
        id: id.to_string(),
        opcode: Some(Opcode {
            offset: 0,
            width: 1,
            endianness: Endianness::Big,
            mask: None,
            value: u64::from(kind),
        }),
        type_key: None,
        direction: if request {
            Direction::ClientToDevice
        } else {
            Direction::DeviceToClient
        },
        role,
        responds_to: (!request).then(|| "ping-request".to_string()),
        responds_to_also: Vec::new(),
        answered_opcodes: Vec::new(),
        fidelity: None,
        segmentation: None,
        initiative: None,
        fields,
    }
}

/// Pedido `Q` + id de 3 dígitos (contador); resposta `R` + o mesmo id (eco) + `0`.
fn spec_with(device_role: DeviceRole) -> Spec {
    let mut spec = Spec::new(Protocol {
        name: "target-01".to_string(),
        transport: Transport::Tcp,
        device_role,
        port: None,
        decryption: None,
    });
    let counter = FieldRule::Counter(CounterRule {
        step: Some(1),
        wrap: None,
        shared_across_types: false,
    });
    spec.messages = vec![
        message(
            "ping-request",
            MessageRole::Request,
            b'Q',
            vec![field("id", 1, 3, SemanticClass::Counter, Some(counter))],
        ),
        message(
            "ping-response",
            MessageRole::Response,
            b'R',
            vec![
                field("magic", 0, 1, SemanticClass::Constant { value: vec![b'R'] }, None),
                field(
                    "id",
                    1,
                    3,
                    SemanticClass::Echo,
                    Some(FieldRule::Echo(EchoRule { request_field: 0 })),
                ),
                field("status", 4, 1, SemanticClass::Constant { value: vec![b'0'] }, None),
            ],
        ),
    ];
    spec
}

fn spec() -> Spec {
    spec_with(DeviceRole::Client)
}

fn recorded_requests() -> Vec<Vec<u8>> {
    (1..=4).map(|n| format!("Q{n:03}").into_bytes()).collect()
}

fn config(allow_active: bool) -> ListenConfig {
    let loopback: SocketAddr = "127.0.0.1:0".parse().expect("loopback address");
    let mut options = LinkOptions::new(ResponseFraming::FixedSize { size: RESPONSE_LEN });
    options.response_timeout = Duration::from_secs(5);
    ListenConfig {
        reference: loopback,
        candidate: loopback,
        options,
        accept_timeout: Duration::from_secs(5),
        allow_active,
    }
}

/// Dispositivo sintético: disca para o `diff`, responde cada pedido repetindo o id (ou um id errado) e devolve os ids
/// que recebeu.
fn dial(address: SocketAddr, echo: Option<&'static [u8]>) -> JoinHandle<Vec<Vec<u8>>> {
    tokio::spawn(async move {
        let mut stream = TcpStream::connect(address).await.expect("dial the diff");
        let mut seen = Vec::new();
        let mut request = [0u8; REQUEST_LEN];
        while stream.read_exact(&mut request).await.is_ok() {
            seen.push(request[1..].to_vec());
            let mut response = vec![b'R'];
            response.extend_from_slice(echo.unwrap_or(&request[1..]));
            response.push(b'0');
            if stream.write_all(&response).await.is_err() {
                break;
            }
        }
        seen
    })
}

struct Run {
    report: DiffReport,
    reference_ids: Vec<Vec<u8>>,
    candidate_ids: Vec<Vec<u8>>,
}

async fn listen_with(reference_echo: Option<&'static [u8]>, candidate_echo: Option<&'static [u8]>) -> Run {
    let spec = spec();
    let pair = config(true).bind(&spec).await.expect("bind the listeners");
    let (reference, candidate) = pair.local_addrs().expect("bound addresses");
    let reference_device = dial(reference, reference_echo);
    let candidate_device = dial(candidate, candidate_echo);
    let outcome = pair.run(&spec, &recorded_requests()).await.expect("diff runs");
    assert!(outcome.reference_peer.ip().is_loopback() && outcome.candidate_peer.ip().is_loopback());
    // O `diff` encerrou as conexões: os dispositivos terminam e entregam o que viram.
    Run {
        report: outcome.report,
        reference_ids: reference_device.await.expect("reference device"),
        candidate_ids: candidate_device.await.expect("candidate device"),
    }
}

#[tokio::test]
async fn devices_that_echo_correctly_are_fully_equivalent() {
    let run = listen_with(None, None).await;
    assert_eq!(run.report.total, 4);
    assert_eq!(run.report.equivalent_percent, Some(100.0));
    assert!(run.report.divergences.is_empty());
}

#[tokio::test]
async fn both_devices_get_the_same_new_transaction_ids() {
    let run = listen_with(None, None).await;
    let fresh: Vec<Vec<u8>> = ["005", "006", "007", "008"]
        .iter()
        .map(|id| id.as_bytes().to_vec())
        .collect();
    assert_eq!(run.reference_ids, fresh, "ids continue after the recorded ones");
    assert_eq!(run.candidate_ids, fresh);
}

#[tokio::test]
async fn candidate_that_gets_the_echo_wrong_is_reported() {
    let run = listen_with(None, Some(WRONG_ECHO)).await;
    assert_eq!(run.report.equivalent_percent, Some(0.0));
    assert_eq!(run.report.by_field.len(), 1);
    assert_eq!(run.report.by_field[0].field, "id");
    assert_eq!(run.report.by_field[0].count, 4);
    assert!(run.report.divergences.iter().all(|d| d.kind == DivergenceKind::Rule));
}

#[tokio::test]
async fn reference_that_gets_the_echo_wrong_is_reported_too() {
    let run = listen_with(Some(WRONG_ECHO), None).await;
    assert_eq!(run.report.equivalent_percent, Some(0.0));
    assert!(
        run.report
            .divergences
            .iter()
            .all(|d| d.field == "id" && d.detail.as_deref() == Some("reference does not repeat the request field"))
    );
}

#[tokio::test]
async fn without_the_explicit_flag_nothing_is_opened() {
    let error = config(false).bind(&spec()).await.expect_err("refused");
    assert!(matches!(error, DiffError::ActiveModeNotAllowed), "{error}");
    assert!(error.to_string().contains("--allow-active"));
}

#[tokio::test]
async fn a_device_that_accepts_connections_is_refused() {
    let error = config(true)
        .bind(&spec_with(DeviceRole::Server))
        .await
        .expect_err("refused");
    assert!(matches!(error, DiffError::ListenNeedsDialingDevice), "{error}");
}

#[tokio::test]
async fn a_device_that_never_dials_in_times_out() {
    let spec = spec();
    let mut short = config(true);
    short.accept_timeout = Duration::from_millis(100);
    let pair = short.bind(&spec).await.expect("bind the listeners");
    let error = pair.run(&spec, &recorded_requests()).await.expect_err("times out");
    assert!(
        matches!(error, DiffError::Reference(_) | DiffError::Candidate(_)),
        "{error}"
    );
}

/// Dispositivo UDP sintético: declara-se com `hello` e responde cada pedido repetindo o id.
async fn dial_udp(address: SocketAddr, hello: &'static [u8]) -> JoinHandle<()> {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("device socket");
    socket.connect(address).await.expect("device connect");
    socket.send(hello).await.expect("first datagram");
    tokio::spawn(async move {
        let mut request = [0u8; REQUEST_LEN];
        for _ in 0..recorded_requests().len() {
            socket.recv(&mut request).await.expect("request");
            let mut response = vec![b'R'];
            response.extend_from_slice(&request[1..]);
            response.push(b'0');
            socket.send(&response).await.expect("response");
        }
    })
}

async fn listen_udp(reference_hello: &'static [u8], candidate_hello: &'static [u8]) -> DiffReport {
    let mut spec = spec();
    spec.protocol.transport = Transport::Udp;
    let pair = config(true).bind(&spec).await.expect("bind the listeners");
    let (reference, candidate) = pair.local_addrs().expect("bound addresses");
    let reference_device = dial_udp(reference, reference_hello).await;
    let candidate_device = dial_udp(candidate, candidate_hello).await;
    let outcome = pair.run(&spec, &recorded_requests()).await.expect("diff runs");
    reference_device.await.expect("reference device");
    candidate_device.await.expect("candidate device");
    outcome.report
}

#[tokio::test]
async fn given_udp_devices_that_differ_only_in_the_first_datagram_when_diffing_then_it_is_reported() {
    let report = listen_udp(b"hello-one", b"hello-two").await;
    assert_eq!((report.total, report.equivalent), (5, 4));
    assert_eq!(report.divergences.len(), 1);
    assert_eq!(report.divergences[0].exchange, 0);
    assert_eq!(
        report.divergences[0].detail.as_deref(),
        Some("first datagram of the device")
    );
}

#[tokio::test]
async fn given_udp_devices_with_the_same_first_datagram_when_diffing_then_everything_is_equivalent() {
    let report = listen_udp(b"hello", b"hello").await;
    assert_eq!((report.total, report.equivalent), (5, 5));
    assert!(report.divergences.is_empty());
}
