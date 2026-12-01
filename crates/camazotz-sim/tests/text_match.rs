//! Protocolo sintético de texto/híbrido em loopback: o pedido traz id de transação em ASCII e o endereço efêmero do
//! cliente; a resposta repete o id, traz data e hora em texto e o tamanho do corpo em decimal ASCII de 5 dígitos.
//!
//! Pedido (36 bytes): `01 | id:6 | 00 | endereço:15 | 00 | caminho:11 | 04`.
//! Resposta: `01 | id:6 | 00 | data:10 | 00 | hora:8 | 00 | tamanho:5 | corpo | 04`.

use std::io::{self, Write};
use std::sync::{Arc, Mutex};
use std::time::{Duration, UNIX_EPOCH};

use camazotz_sim::{DivergenceKind, Options, Plan, RecordedMessage, Recording, Reply, SessionLog, Simulator};
use camazotz_sim::{PlanClock, compare_replies_to};
use camazotz_spec::{
    Confidence, DeviceRole, Direction, EchoRule, Endianness, Field, FieldRule, MessageRole, MessageType, Protocol,
    SemanticClass, Spec, TimestampFormat, TimestampRule, Transport,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(5);
/// 2024-02-29 13:05:09 UTC.
const NOW_SECONDS: u64 = 1_709_211_909;
const STATUS_BODY: &[u8] = br#"{"ok":true}"#;
const REBOOT_BODY: &[u8] = br#"{"reboot":1}"#;

fn request(id: &str, address: &str, path: &str) -> Vec<u8> {
    [
        &[0x01][..],
        id.as_bytes(),
        &[0],
        address.as_bytes(),
        &[0],
        path.as_bytes(),
        &[0x04],
    ]
    .concat()
}

fn response(id: &str, date: &str, time: &str, body: &[u8]) -> Vec<u8> {
    let size = format!("{:05}", body.len());
    [
        &[0x01][..],
        id.as_bytes(),
        &[0],
        date.as_bytes(),
        &[0],
        time.as_bytes(),
        &[0],
        size.as_bytes(),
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

fn request_type(id: &str, path: &str) -> MessageType {
    MessageType {
        id: id.to_owned(),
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
            field("transaction", 1, 6, SemanticClass::Counter, None),
            field("client_address", 8, 15, SemanticClass::Volatile, None),
            constant("path", 24, path.as_bytes()),
            constant("end", 35, &[0x04]),
        ],
    }
}

fn response_type(id: &str, answers: &str, body: &[u8]) -> MessageType {
    let timestamp = |format| Some(FieldRule::Timestamp(TimestampRule { format }));
    MessageType {
        id: id.to_owned(),
        opcode: None,
        direction: Direction::DeviceToClient,
        role: MessageRole::Response,
        responds_to: Some(answers.to_owned()),
        responds_to_also: Vec::new(),
        answered_opcodes: Vec::new(),
        type_key: None,
        fidelity: None,
        segmentation: None,
        initiative: None,
        fields: vec![
            constant("start", 0, &[0x01]),
            // O campo 1 do pedido é o id de transação.
            field(
                "transaction",
                1,
                6,
                SemanticClass::Echo,
                Some(FieldRule::Echo(EchoRule { request_field: 1 })),
            ),
            field(
                "date",
                8,
                10,
                SemanticClass::Timestamp,
                timestamp(TimestampFormat::DateDmy),
            ),
            field(
                "time",
                19,
                8,
                SemanticClass::Timestamp,
                timestamp(TimestampFormat::TimeHms),
            ),
            field("size", 28, 5, SemanticClass::Size, None),
            constant("body", 33, body),
            constant("end", 33 + body.len(), &[0x04]),
        ],
    }
}

fn spec() -> Spec {
    let mut spec = Spec::new(Protocol {
        name: "target-01".to_owned(),
        transport: Transport::Tcp,
        device_role: DeviceRole::Server,
        port: None,
        decryption: None,
    });
    spec.messages = vec![
        request_type("status-request", "/Dev/Status"),
        response_type("status-response", "status-request", STATUS_BODY),
        request_type("reboot-request", "/Dev/Reboot"),
        response_type("reboot-response", "reboot-request", REBOOT_BODY),
    ];
    spec
}

fn recording() -> Recording {
    let message = |direction, bytes| RecordedMessage { direction, bytes };
    Recording::new(vec![
        message(
            Direction::ClientToDevice,
            request("000001", "127.0.0.1:50001", "/Dev/Status"),
        ),
        message(
            Direction::DeviceToClient,
            response("000001", "01/03/2025", "12:30:45", STATUS_BODY),
        ),
        message(
            Direction::ClientToDevice,
            request("000002", "127.0.0.1:50001", "/Dev/Reboot"),
        ),
        message(
            Direction::DeviceToClient,
            response("000002", "01/03/2025", "12:30:46", REBOOT_BODY),
        ),
    ])
    .unwrap()
}

fn fixed_clock() -> PlanClock {
    Arc::new(|| UNIX_EPOCH + Duration::from_secs(NOW_SECONDS))
}

fn plan() -> Plan {
    Plan::build(spec(), &recording()).unwrap().with_clock(fixed_clock())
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
fn the_plan_reproduces_its_recording_despite_the_fresh_timestamps() {
    assert!(plan().unreproduced_types().is_empty());
}

#[tokio::test]
async fn a_request_with_another_ephemeral_port_and_a_new_id_gets_the_new_id_echoed_and_the_current_time() {
    let log = with_client(plan(), |mut client| async move {
        let asked = request("000777", "127.0.0.1:61234", "/Dev/Status");
        let answered = ask(&mut client, &asked, 45).await;
        assert_eq!(answered, response("000777", "29/02/2024", "13:05:09", STATUS_BODY));
    })
    .await;
    let entries = log.entries();
    assert_eq!(entries[0]["message_type"], "status-request");
    assert_eq!(entries[1]["message_type"], "status-response");
    assert_eq!(entries[1]["level"], "dynamic_fields");
    assert!(entries[1].get("fallback_reason").is_none());
}

#[tokio::test]
async fn a_request_field_that_the_response_echoes_does_not_take_part_in_the_match() {
    // O id de transação do pedido não tem classe própria: só o eco da resposta o mostra variável.
    let mut spec = spec();
    for message in spec
        .messages
        .iter_mut()
        .filter(|message| message.role == MessageRole::Request)
    {
        message.fields[1].semantics = SemanticClass::Unknown;
    }
    let plan = Plan::build(spec, &recording()).unwrap().with_clock(fixed_clock());
    with_client(plan, |mut client| async move {
        let asked = request("000999", "127.0.0.1:61234", "/Dev/Status");
        let answered = ask(&mut client, &asked, 45).await;
        assert_eq!(answered, response("000999", "29/02/2024", "13:05:09", STATUS_BODY));
    })
    .await;
}

#[tokio::test]
async fn a_request_field_that_no_response_echoes_still_takes_part_in_the_match() {
    let mut spec = spec();
    for message in spec
        .messages
        .iter_mut()
        .filter(|message| message.role == MessageRole::Request)
    {
        // O endereço deixa de ser volátil e nenhuma resposta o ecoa: o pedido com outro endereço não casa.
        message.fields[2].semantics = SemanticClass::Unknown;
    }
    let plan = Plan::build(spec, &recording()).unwrap().with_clock(fixed_clock());
    let log = with_client(plan, |mut client| async move {
        let asked = request("000999", "127.0.0.1:61234", "/Dev/Status");
        client.write_all(&asked).await.unwrap();
        let mut sink = [0u8; 1];
        assert!(
            timeout(Duration::from_millis(200), client.read(&mut sink))
                .await
                .is_err()
        );
    })
    .await;
    assert!(log.entries().iter().all(|entry| entry["event"] != "sent"));
}

#[tokio::test]
async fn requests_sent_in_a_burst_before_the_first_response_are_paired_with_their_own_responses() {
    let message = |direction, bytes| RecordedMessage { direction, bytes };
    let burst = Recording::new(vec![
        message(
            Direction::ClientToDevice,
            request("000001", "127.0.0.1:50001", "/Dev/Status"),
        ),
        message(
            Direction::ClientToDevice,
            request("000002", "127.0.0.1:50001", "/Dev/Reboot"),
        ),
        message(
            Direction::DeviceToClient,
            response("000001", "01/03/2025", "12:30:45", STATUS_BODY),
        ),
        message(
            Direction::DeviceToClient,
            response("000002", "01/03/2025", "12:30:46", REBOOT_BODY),
        ),
    ])
    .unwrap();
    let plan = Plan::build(spec(), &burst).unwrap().with_clock(fixed_clock());
    with_client(plan, |mut client| async move {
        let status = ask(&mut client, &request("000010", "127.0.0.1:50001", "/Dev/Status"), 45).await;
        assert_eq!(status, response("000010", "29/02/2024", "13:05:09", STATUS_BODY));
        let reboot = ask(&mut client, &request("000011", "127.0.0.1:50001", "/Dev/Reboot"), 46).await;
        assert_eq!(reboot, response("000011", "29/02/2024", "13:05:09", REBOOT_BODY));
    })
    .await;
}

#[tokio::test]
async fn the_type_comes_from_the_resource_path_and_the_size_follows_the_body_of_that_type() {
    with_client(plan(), |mut client| async move {
        let asked = request("004242", "127.0.0.1:40000", "/Dev/Reboot");
        let answered = ask(&mut client, &asked, 46).await;
        assert_eq!(answered, response("004242", "29/02/2024", "13:05:09", REBOOT_BODY));
        assert_eq!(&answered[28..33], b"00012");
    })
    .await;
}

#[tokio::test]
async fn consecutive_requests_each_get_their_own_echo() {
    with_client(plan(), |mut client| async move {
        for id in ["000010", "000011"] {
            let answered = ask(&mut client, &request(id, "127.0.0.1:55555", "/Dev/Status"), 45).await;
            assert_eq!(&answered[1..7], id.as_bytes());
        }
    })
    .await;
}

#[tokio::test]
async fn the_clock_moves_the_timestamp_between_answers() {
    let ticks = Arc::new(Mutex::new(NOW_SECONDS));
    let clock: PlanClock = {
        let ticks = Arc::clone(&ticks);
        Arc::new(move || {
            let mut seconds = ticks.lock().unwrap();
            *seconds += 60;
            UNIX_EPOCH + Duration::from_secs(*seconds)
        })
    };
    let plan = Plan::build(spec(), &recording()).unwrap().with_clock(clock);
    with_client(plan, |mut client| async move {
        let first = ask(&mut client, &request("000001", "127.0.0.1:11111", "/Dev/Status"), 45).await;
        let second = ask(&mut client, &request("000002", "127.0.0.1:11111", "/Dev/Status"), 45).await;
        assert_eq!(&first[19..27], b"13:06:09");
        assert_eq!(&second[19..27], b"13:07:09");
    })
    .await;
}

#[tokio::test]
async fn a_request_of_a_type_nobody_recorded_is_logged_as_unknown_and_not_invented() {
    let log = with_client(plan(), |mut client| async move {
        client
            .write_all(&request("000001", "127.0.0.1:50001", "/Dev/Unseen_"))
            .await
            .unwrap();
        let mut sink = [0u8; 1];
        // Sem resposta: o simulador espera mais bytes ou ignora; nada chega dentro de um instante.
        assert!(
            timeout(Duration::from_millis(200), client.read(&mut sink))
                .await
                .is_err()
        );
    })
    .await;
    let entries = log.entries();
    assert_eq!(entries[0]["event"], "received");
    assert!(entries.iter().all(|entry| entry["event"] != "sent"));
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
fn diff_accepts_a_candidate_that_echoes_the_request_and_stamps_a_close_time() {
    let asked = vec![request("000900", "127.0.0.1:50001", "/Dev/Status")];
    let reference = vec![response("000900", "29/02/2024", "13:05:09", STATUS_BODY)];
    let candidate = vec![response("000900", "29/02/2024", "13:05:11", STATUS_BODY)];
    assert!(divergence_fields(&asked, &reference, &candidate).is_empty());
}

#[test]
fn diff_flags_an_echo_that_does_not_repeat_the_request_field() {
    let asked = vec![request("000900", "127.0.0.1:50001", "/Dev/Status")];
    let reference = vec![response("000900", "29/02/2024", "13:05:09", STATUS_BODY)];
    let candidate = vec![response("000001", "29/02/2024", "13:05:09", STATUS_BODY)];
    assert_eq!(
        divergence_fields(&asked, &reference, &candidate),
        [("transaction".to_owned(), DivergenceKind::Rule)]
    );
}

#[test]
fn diff_flags_a_timestamp_outside_the_format_and_one_outside_the_tolerance() {
    let asked = vec![request("000900", "127.0.0.1:50001", "/Dev/Status")];
    let reference = vec![response("000900", "29/02/2024", "13:05:09", STATUS_BODY)];
    let malformed = vec![response("000900", "31/02/2024", "13:05:09", STATUS_BODY)];
    let late = vec![response("000900", "29/02/2024", "13:15:09", STATUS_BODY)];
    assert_eq!(
        divergence_fields(&asked, &reference, &malformed),
        [("date".to_owned(), DivergenceKind::Rule)]
    );
    assert_eq!(
        divergence_fields(&asked, &reference, &late),
        [("time".to_owned(), DivergenceKind::Rule)]
    );
}

#[test]
fn diff_ignores_a_volatile_field_and_says_so() {
    let mut volatile_response = spec();
    volatile_response.messages[1]
        .fields
        .push(field("session", 45, 1, SemanticClass::Volatile, None));
    let reference = vec![response("000900", "29/02/2024", "13:05:09", STATUS_BODY)];
    let candidate = reference.clone();
    let report = compare_replies_to(
        &volatile_response,
        &[request("000900", "127.0.0.1:50001", "/Dev/Status")],
        &replies_of(&reference),
        &replies_of(&candidate),
    );
    assert!(
        report
            .warnings
            .iter()
            .any(|warning| warning.field == "session" && warning.note.contains("volatile"))
    );
}

#[test]
fn diff_checks_an_ascii_decimal_size_by_the_message_length() {
    let asked = vec![request("000900", "127.0.0.1:50001", "/Dev/Status")];
    let reference = vec![response("000900", "29/02/2024", "13:05:09", STATUS_BODY)];
    let mut wrong_size = reference[0].clone();
    wrong_size[28..33].copy_from_slice(b"99999");
    assert_eq!(
        divergence_fields(&asked, &reference, &[wrong_size]),
        [("size".to_owned(), DivergenceKind::Rule)]
    );
}
