//! Protocolo sintético de texto com campos delimitados: o pedido traz o endpoint do cliente (largura variável, fecha com
//! NUL) e a resposta o repete, com o tamanho do que vem depois do campo de tamanho em decimal ASCII de 5 dígitos.
//!
//! Pedido: `01 | tamanho:5 | caminho:11 | 00 | endpoint | 00 | 04`.
//! Resposta: `01 | tamanho:5 | endpoint | 00 | corpo | 04`.

use std::io::{self, Write};
use std::sync::{Arc, Mutex};
use std::time::{Duration, UNIX_EPOCH};

use camazotz_sim::{DivergenceKind, Options, Plan, RecordedMessage, Recording, Reply, SessionLog, Simulator};
use camazotz_sim::{PlanClock, compare_replies_to};
use camazotz_spec::{
    Confidence, DeviceRole, Direction, EchoRule, Endianness, Field, FieldRule, MessageRole, MessageType, Protocol,
    SemanticClass, SizeRule, SizeSpan, Spec, Transport,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(5);
const PATH: &[u8] = b"/Dev/Status";
const BODY: &[u8] = br#"{"ok":true}"#;

fn request(endpoint: &str) -> Vec<u8> {
    let after = PATH.len() + 1 + endpoint.len() + 1 + 1;
    [
        &[0x01][..],
        format!("{after:05}").as_bytes(),
        PATH,
        &[0],
        endpoint.as_bytes(),
        &[0, 0x04],
    ]
    .concat()
}

fn response(endpoint: &str, body: &[u8]) -> Vec<u8> {
    let after = endpoint.len() + 1 + body.len() + 1;
    [
        &[0x01][..],
        format!("{after:05}").as_bytes(),
        endpoint.as_bytes(),
        &[0],
        body,
        &[0x04],
    ]
    .concat()
}

fn field(name: &str, offset: usize, width: usize, semantics: SemanticClass, rule: Option<FieldRule>) -> Field {
    Field {
        name: name.to_owned(),
        offset,
        width,
        endianness: Endianness::Big,
        semantics,
        confidence: Confidence::new(1.0).unwrap(),
        evidence: Vec::new(),
        rule,
        delimiter: None,
        width_from: None,
    }
}

fn constant(name: &str, offset: usize, bytes: &[u8]) -> Field {
    field(
        name,
        offset,
        bytes.len(),
        SemanticClass::Constant { value: bytes.to_vec() },
        None,
    )
}

fn size_after_field() -> Option<FieldRule> {
    Some(FieldRule::Size(SizeRule {
        span: SizeSpan::AfterField,
        scale: 1,
        delta: 0,
    }))
}

fn spec() -> Spec {
    let mut spec = Spec::new(Protocol {
        name: "target-01".to_owned(),
        transport: Transport::Tcp,
        device_role: DeviceRole::Server,
        port: None,
        decryption: None,
    });
    let mut endpoint = field("endpoint", 18, 5, SemanticClass::Volatile, None);
    endpoint.delimiter = Some(0);
    let status_request = MessageType {
        id: "status-request".to_owned(),
        opcode: None,
        direction: Direction::ClientToDevice,
        role: MessageRole::Request,
        responds_to: None,
        responds_to_also: Vec::new(),
        answered_opcodes: Vec::new(),
        type_key: None,
        fidelity: None,
        segmentation: None,
        initiative: None,
        fields: vec![
            constant("start", 0, &[0x01]),
            field("size", 1, 5, SemanticClass::Size, size_after_field()),
            constant("path", 6, PATH),
            endpoint,
            // Depois do campo de largura variável um constante mudaria de posição e o pedido não casaria mais.
            field("end", 24, 1, SemanticClass::Unknown, None),
        ],
    };
    let mut echoed = field(
        "endpoint",
        6,
        5,
        SemanticClass::Echo,
        Some(FieldRule::Echo(EchoRule { request_field: 3 })),
    );
    echoed.delimiter = Some(0);
    let status_response = MessageType {
        id: "status-response".to_owned(),
        opcode: None,
        direction: Direction::DeviceToClient,
        role: MessageRole::Response,
        responds_to: Some("status-request".to_owned()),
        responds_to_also: Vec::new(),
        answered_opcodes: Vec::new(),
        type_key: None,
        fidelity: None,
        segmentation: None,
        initiative: None,
        fields: vec![
            constant("start", 0, &[0x01]),
            field("size", 1, 5, SemanticClass::Size, size_after_field()),
            echoed,
            constant("body", 12, BODY),
            constant("end", 12 + BODY.len(), &[0x04]),
        ],
    };
    spec.messages = vec![status_request, status_response];
    spec
}

fn recording() -> Recording {
    let message = |direction, bytes| RecordedMessage { direction, bytes };
    Recording::new(vec![
        message(Direction::ClientToDevice, request("50001")),
        message(Direction::DeviceToClient, response("50001", BODY)),
    ])
    .unwrap()
}

fn plan() -> Plan {
    let clock: PlanClock = Arc::new(|| UNIX_EPOCH);
    Plan::build(spec(), &recording()).unwrap().with_clock(clock)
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

/// Sobe o simulador, roda `exchange` com um cliente conectado e devolve o log.
async fn with_client<F, Fut>(plan: Plan, exchange: F) -> SharedBuffer
where
    F: FnOnce(TcpStream) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let buffer = SharedBuffer::default();
    let log = SessionLog::new(Box::new(buffer.clone()), Box::new(|| UNIX_EPOCH));
    let simulator = Simulator::new(plan, log, Options::default());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (stop, stopped) = oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        simulator
            .serve_tcp(listener, async {
                // O emissor solto também encerra o servidor; o resultado não importa.
                stopped.await.ok();
            })
            .await
    });
    let client = TcpStream::connect(address).await.unwrap();
    timeout(WAIT, exchange(client)).await.unwrap();
    stop.send(()).unwrap();
    timeout(WAIT, server).await.unwrap().unwrap().unwrap();
    buffer
}

async fn ask(client: &mut TcpStream, request: &[u8], answer_len: usize) -> Vec<u8> {
    client.write_all(request).await.unwrap();
    let mut bytes = vec![0u8; answer_len];
    timeout(WAIT, client.read_exact(&mut bytes)).await.unwrap().unwrap();
    bytes
}

#[test]
fn the_plan_reproduces_its_recording() {
    assert!(plan().unreproduced_types().is_empty());
}

#[tokio::test]
async fn an_endpoint_with_fewer_digits_is_echoed_whole_and_the_size_follows() {
    let log = with_client(plan(), |mut client| async move {
        let answered = ask(&mut client, &request("443"), response("443", BODY).len()).await;
        assert_eq!(answered, response("443", BODY));
        assert_eq!(&answered[1..6], b"00016");
    })
    .await;
    let entries = log.entries();
    assert_eq!(entries[1]["event"], "sent");
    assert_eq!(entries[1]["level"], "dynamic_fields");
    let detail = entries[1]["detail"].as_str().unwrap();
    assert!(
        detail.contains("echo endpoint rewritten with 3 bytes (recorded 5)"),
        "{detail}"
    );
}

#[tokio::test]
async fn an_endpoint_with_more_digits_is_echoed_whole_and_the_size_follows() {
    let long = "192.0.2.10:8080";
    with_client(plan(), |mut client| async move {
        let answered = ask(&mut client, &request(long), response(long, BODY).len()).await;
        assert_eq!(answered, response(long, BODY));
    })
    .await;
}

#[tokio::test]
async fn an_endpoint_of_the_recorded_width_is_answered_without_a_width_note() {
    let log = with_client(plan(), |mut client| async move {
        let answered = ask(&mut client, &request("61234"), response("61234", BODY).len()).await;
        assert_eq!(answered, response("61234", BODY));
    })
    .await;
    let entries = log.entries();
    assert_eq!(entries[1]["level"], "dynamic_fields");
    assert!(entries[1].get("detail").is_none_or(|detail| detail.is_null()));
}

#[tokio::test]
async fn consecutive_requests_of_different_widths_each_get_their_own_echo() {
    with_client(plan(), |mut client| async move {
        for endpoint in ["7", "123456", "80"] {
            let answered = ask(&mut client, &request(endpoint), response(endpoint, BODY).len()).await;
            assert_eq!(answered, response(endpoint, BODY));
        }
    })
    .await;
}

fn replies_of(answers: &[Vec<u8>]) -> Vec<Reply> {
    answers.iter().cloned().map(Reply::Message).collect()
}

fn divergence_fields(
    requests: &[Vec<u8>],
    reference: &[Vec<u8>],
    candidate: &[Vec<u8>],
) -> Vec<(String, DivergenceKind)> {
    compare_replies_to(&spec(), requests, &replies_of(reference), &replies_of(candidate))
        .divergences
        .into_iter()
        .map(|divergence| (divergence.field, divergence.kind))
        .collect()
}

#[test]
fn diff_accepts_an_echo_of_another_width_when_it_repeats_the_request() {
    let asked = vec![request("443")];
    let answers = vec![response("443", BODY)];
    assert!(divergence_fields(&asked, &answers, &answers).is_empty());
}

#[test]
fn diff_flags_an_echo_that_repeats_a_different_value() {
    let asked = vec![request("443")];
    let reference = vec![response("443", BODY)];
    let candidate = vec![response("50001", BODY)];
    assert!(!divergence_fields(&asked, &reference, &candidate).is_empty());
}
