//! Identidade fictícia (serial e MAC) e várias instâncias, com especificação e gravação sintéticas.
//!
//! Resposta `info` (0x81): `[op:1][tamanho:1][serial:8][mac:6][nota:14]`; o serial também aparece na nota, fora dos
//! campos marcados. Resposta `tagged` (0x82): `[op:1][tamanho:1][serial até ';'][";ok"]`, com serial de largura
//! variável.

use std::io::{self, Write};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use camazotz_sim::{
    Fleet, FleetConfig, Identity, IdentityError, Options, Plan, RecordedMessage, Recording, SessionLog, SimError,
};
use camazotz_spec::{
    Confidence, DeviceRole, Direction, Endianness, Field, FieldRule, MessageRole, MessageType, Opcode, Protocol,
    SemanticClass, SensitiveKind, SensitiveMark, SizeRule, SizeSpan, Spec, StringEncoding, Transport,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::time::timeout;

const SERIAL: &[u8] = b"ORIG0001";
const MAC: [u8; 6] = [0x00, 0x1B, 0x44, 0x11, 0x3A, 0xB7];
const NOTE: &[u8] = b"id=ORIG0001 ok";
const INFO_LEN: usize = 30;
const WAIT: Duration = Duration::from_secs(5);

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

fn size_field() -> Field {
    field(
        "size",
        1,
        1,
        SemanticClass::Size,
        Some(FieldRule::Size(SizeRule {
            span: SizeSpan::WholeMessage,
            scale: 1,
            delta: 0,
        })),
    )
}

fn text() -> SemanticClass {
    SemanticClass::String {
        encoding: StringEncoding::Ascii,
    }
}

fn message(id: &str, op: u64, request: Option<&str>, fields: Vec<Field>) -> MessageType {
    let is_request = request.is_none();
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

fn spec() -> Spec {
    let mut spec = Spec::new(Protocol {
        name: "target-01".to_owned(),
        transport: Transport::Tcp,
        device_role: DeviceRole::Server,
        port: None,
        decryption: None,
    });
    let info = vec![
        size_field(),
        field("serial", 2, 8, text(), None),
        field("mac", 10, 6, SemanticClass::Unknown, None),
        field("note", 16, 14, text(), None),
    ];
    let mut tagged_serial = field("serial", 2, 8, text(), None);
    tagged_serial.delimiter = Some(b';');
    let tagged = vec![size_field(), tagged_serial, field("tail", 10, 3, text(), None)];
    spec.messages = vec![
        message("info-request", 0x01, None, Vec::new()),
        message("info-response", 0x81, Some("info-request"), info),
        message("tagged-request", 0x02, None, Vec::new()),
        message("tagged-response", 0x82, Some("tagged-request"), tagged),
    ];
    spec.sensitive = [
        ("info-response", "serial", SensitiveKind::Serial),
        ("info-response", "mac", SensitiveKind::Mac),
        ("tagged-response", "serial", SensitiveKind::Serial),
    ]
    .into_iter()
    .map(|(message, field, kind)| SensitiveMark {
        message: message.to_owned(),
        field: field.to_owned(),
        kind,
        path: None,
    })
    .collect();
    spec
}

fn info_response(serial: &[u8], mac: &[u8], note: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0x81, u8::try_from(INFO_LEN).unwrap()];
    bytes.extend_from_slice(serial);
    bytes.extend_from_slice(mac);
    bytes.extend_from_slice(note);
    bytes
}

fn tagged_response(serial: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0x82, 0];
    bytes.extend_from_slice(serial);
    bytes.extend_from_slice(b";ok");
    bytes[1] = u8::try_from(bytes.len()).unwrap();
    bytes
}

fn plan() -> Plan {
    let sent = |bytes: Vec<u8>| RecordedMessage {
        direction: Direction::ClientToDevice,
        bytes,
    };
    let received = |bytes: Vec<u8>| RecordedMessage {
        direction: Direction::DeviceToClient,
        bytes,
    };
    let recording = Recording::new(vec![
        sent(vec![0x01]),
        received(info_response(SERIAL, &MAC, NOTE)),
        sent(vec![0x02]),
        received(tagged_response(SERIAL)),
    ])
    .unwrap();
    Plan::build(spec(), &recording).unwrap()
}

fn answer(plan: &Plan, request: &[u8]) -> Vec<u8> {
    let mut state = plan.new_session();
    plan.respond(&mut state, request)
        .response
        .expect("pedido conhecido")
        .bytes
}

fn explicit(serial: &str, mac: &str) -> Identity {
    Identity::explicit(Some(serial), Some(mac), 0, 0).unwrap()
}

#[test]
fn configured_serial_and_mac_replace_the_recorded_ones_with_the_same_size() {
    let plan = plan()
        .with_identity(&explicit("ZZ000001", "02:00:5e:10:00:01"), false)
        .unwrap();
    let reply = answer(&plan, &[0x01]);
    assert_eq!(reply.len(), INFO_LEN);
    assert_eq!(usize::from(reply[1]), INFO_LEN);
    assert_eq!(&reply[2..10], b"ZZ000001");
    assert_eq!(&reply[10..16], &[0x02, 0x00, 0x5E, 0x10, 0x00, 0x01]);
}

#[test]
fn serial_in_unmarked_text_of_the_message_is_replaced_too() {
    let plan = plan()
        .with_identity(&explicit("ZZ000001", "02:00:5e:10:00:01"), false)
        .unwrap();
    assert_eq!(&answer(&plan, &[0x01])[16..], b"id=ZZ000001 ok");
}

#[test]
fn derived_identity_keeps_the_shape_is_repeatable_and_never_the_recorded_value() {
    let derived = Identity::derived(42, 0);
    let first = answer(&plan().with_identity(&derived, false).unwrap(), &[0x01]);
    let again = answer(&plan().with_identity(&derived, false).unwrap(), &[0x01]);
    assert_eq!(first, again);
    assert_eq!(first.len(), INFO_LEN);
    let serial = &first[2..10];
    assert_ne!(serial, SERIAL);
    assert!(serial[..4].iter().all(u8::is_ascii_uppercase) && serial[4..].iter().all(u8::is_ascii_digit));
    assert_ne!(&first[10..16], &MAC);
    assert_eq!(&first[16..19], b"id=");
    assert_eq!(&first[19..27], serial);
}

#[test]
fn another_seed_gives_another_identity() {
    let one = answer(&plan().with_identity(&Identity::derived(1, 0), false).unwrap(), &[0x01]);
    let two = answer(&plan().with_identity(&Identity::derived(2, 0), false).unwrap(), &[0x01]);
    assert_ne!(one[2..16], two[2..16]);
}

#[test]
fn serial_seen_in_the_capture_is_refused_and_accepted_with_the_flag() {
    let captured = Identity::explicit(Some("ORIG0001"), None, 0, 0).unwrap();
    let refused = plan().with_identity(&captured, false).unwrap_err();
    assert!(matches!(
        refused,
        SimError::Identity(IdentityError::CapturedIdentity(SensitiveKind::Serial))
    ));
    assert!(refused.to_string().contains("--allow-captured-identity"));

    let allowed = plan().with_identity(&captured, true).unwrap();
    assert_eq!(&answer(&allowed, &[0x01])[2..10], SERIAL);
}

#[test]
fn mac_seen_in_the_capture_is_refused_in_any_notation() {
    let captured = Identity::explicit(None, Some("00-1B-44-11-3A-B7"), 0, 0).unwrap();
    let refused = plan().with_identity(&captured, false).unwrap_err();
    assert!(matches!(
        refused,
        SimError::Identity(IdentityError::CapturedIdentity(SensitiveKind::Mac))
    ));
    assert!(plan().with_identity(&captured, true).is_ok());
}

#[test]
fn serial_of_another_width_is_refused_in_a_fixed_field() {
    let refused = plan()
        .with_identity(&Identity::explicit(Some("SHORT"), None, 0, 0).unwrap(), false)
        .unwrap_err();
    assert!(matches!(
        refused,
        SimError::Identity(IdentityError::WidthMismatch {
            kind: SensitiveKind::Serial,
            recorded: 8,
            configured: 5,
        })
    ));
}

#[test]
fn serial_of_another_width_in_a_delimited_field_recomputes_the_size() {
    // O tipo `tagged` tem o serial delimitado, mas o tipo `info` o tem fixo: só vale com um serial de 8 bytes ali.
    let mut variable = spec();
    variable.sensitive.retain(|mark| mark.message == "tagged-response");
    let recording = Recording::new(vec![
        RecordedMessage {
            direction: Direction::ClientToDevice,
            bytes: vec![0x02],
        },
        RecordedMessage {
            direction: Direction::DeviceToClient,
            bytes: tagged_response(SERIAL),
        },
    ])
    .unwrap();
    let plan = Plan::build(variable, &recording)
        .unwrap()
        .with_identity(
            &Identity::explicit(Some("LONGER-SERIAL-01"), None, 0, 0).unwrap(),
            false,
        )
        .unwrap();
    let reply = answer(&plan, &[0x02]);
    assert_eq!(&reply[2..18], b"LONGER-SERIAL-01");
    assert!(reply.ends_with(b";ok"));
    assert_eq!(usize::from(reply[1]), reply.len());
}

/// Destino de log em memória, para o teste ler as linhas.
#[derive(Clone, Default)]
struct Sink(Arc<Mutex<Vec<u8>>>);

impl Write for Sink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Sink {
    fn lines(&self) -> Vec<serde_json::Value> {
        let text = String::from_utf8(self.0.lock().unwrap().clone()).unwrap();
        text.lines().map(|line| serde_json::from_str(line).unwrap()).collect()
    }
}

fn three_identities() -> Vec<Identity> {
    (0..3).map(|index| Identity::derived(7, index)).collect()
}

fn fleet(sink: &Sink) -> Fleet {
    let config = FleetConfig {
        identities: three_identities(),
        allow_captured_identity: false,
        options: Options::default(),
        events: None,
    };
    Fleet::new(&plan(), &SessionLog::with_system_clock(Box::new(sink.clone())), config).unwrap()
}

async fn ask(address: std::net::SocketAddr) -> Vec<u8> {
    let mut stream = TcpStream::connect(address).await.unwrap();
    stream.write_all(&[0x01]).await.unwrap();
    let mut reply = vec![0u8; INFO_LEN];
    timeout(WAIT, stream.read_exact(&mut reply)).await.unwrap().unwrap();
    reply
}

#[tokio::test]
async fn three_server_instances_answer_with_their_own_identity_and_log_their_number() {
    let sink = Sink::default();
    let fleet = fleet(&sink);
    let mut listeners = Vec::new();
    for _ in 0..3 {
        listeners.push(TcpListener::bind("127.0.0.1:0").await.unwrap());
    }
    let addresses: Vec<_> = listeners
        .iter()
        .map(|listener| listener.local_addr().unwrap())
        .collect();
    let (stop, stopped) = oneshot::channel::<()>();
    let serving = tokio::spawn(async move {
        fleet
            .serve_tcp(listeners, async {
                stopped.await.ok();
            })
            .await
    });

    let mut replies = Vec::new();
    for address in &addresses {
        replies.push(ask(*address).await);
    }
    stop.send(()).unwrap();
    timeout(WAIT, serving).await.unwrap().unwrap().unwrap();

    for (index, reply) in replies.iter().enumerate() {
        assert_eq!(reply.len(), INFO_LEN);
        let expected = answer(
            &plan().with_identity(&Identity::derived(7, index), false).unwrap(),
            &[0x01],
        );
        assert_eq!(reply, &expected, "instance {}", index + 1);
    }
    assert_ne!(replies[0][2..16], replies[1][2..16]);
    assert_ne!(replies[1][2..16], replies[2][2..16]);
    assert_ne!(replies[0][2..16], replies[2][2..16]);

    let mut instances: Vec<u64> = sink
        .lines()
        .iter()
        .filter(|line| line["event"] == "sent")
        .map(|line| line["instance"].as_u64().expect("entrada com a instância"))
        .collect();
    instances.sort_unstable();
    assert_eq!(instances, [1, 2, 3]);
}

#[tokio::test]
async fn three_client_instances_dial_one_server_each_with_its_own_identity() {
    let sink = Sink::default();
    let fleet = fleet(&sink);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let peer = tokio::spawn(async move {
        let mut replies = Vec::new();
        for _ in 0..3 {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(&[0x01]).await.unwrap();
            let mut reply = vec![0u8; INFO_LEN];
            stream.read_exact(&mut reply).await.unwrap();
            replies.push(reply);
        }
        replies
    });

    timeout(WAIT, fleet.dial_tcp(address)).await.unwrap().unwrap();
    let replies = timeout(WAIT, peer).await.unwrap().unwrap();

    let mut identities: Vec<Vec<u8>> = replies.iter().map(|reply| reply[2..16].to_vec()).collect();
    identities.sort();
    identities.dedup();
    assert_eq!(identities.len(), 3);
    let expected: Vec<Vec<u8>> = (0..3)
        .map(|index| {
            answer(
                &plan().with_identity(&Identity::derived(7, index), false).unwrap(),
                &[0x01],
            )[2..16]
                .to_vec()
        })
        .collect();
    assert!(replies.iter().all(|reply| expected.contains(&reply[2..16].to_vec())));
}

#[test]
fn fleet_without_instances_or_with_a_captured_identity_does_not_start() {
    let log = SessionLog::with_system_clock(Box::new(Sink::default()));
    let none = FleetConfig {
        identities: Vec::new(),
        allow_captured_identity: false,
        options: Options::default(),
        events: None,
    };
    assert!(Fleet::new(&plan(), &log, none).is_err());

    let captured = FleetConfig {
        identities: vec![Identity::explicit(Some("ORIG0001"), None, 0, 0).unwrap()],
        allow_captured_identity: false,
        options: Options::default(),
        events: None,
    };
    assert!(matches!(
        Fleet::new(&plan(), &log, captured),
        Err(SimError::Identity(IdentityError::CapturedIdentity(
            SensitiveKind::Serial
        )))
    ));
}

#[test]
fn setup_hook_runs_once_per_instance_with_its_number() {
    let log = SessionLog::with_system_clock(Box::new(Sink::default()));
    let config = FleetConfig {
        identities: three_identities(),
        allow_captured_identity: false,
        options: Options::default(),
        events: None,
    };
    let mut seen = Vec::new();
    Fleet::with_setup(&plan(), &log, config, |info, plan| {
        seen.push(info.number);
        Ok(plan)
    })
    .unwrap();
    assert_eq!(seen, [1, 2, 3]);
}
