//! Checksum recalculado por último e id de sessão por conexão, com especificação e gravação sintéticas.
//!
//! Quadro: `[op:1][sessão:4][corpo:1][crc16 modbus, little-endian: 2]`; o CRC cobre tudo antes dele. Pedidos 0x01/0x02
//! e respostas 0x81/0x82.

use std::sync::Arc;

use camazotz_sim::{Plan, RecordedMessage, Recording, Response};
use camazotz_spec::{
    ChecksumAlgorithm, ChecksumPosition, ChecksumRule, Confidence, CrcParams, DeviceRole, Direction, Endianness, Field,
    FieldRule, MessageRole, MessageType, Opcode, Protocol, SemanticClass, SessionIdRule, SessionOrigin, Spec,
    Transport,
};

const CRC: ChecksumRule = ChecksumRule {
    algorithm: ChecksumAlgorithm::Crc(CrcParams::CRC16_MODBUS),
    start: 0,
    position: ChecksumPosition::End,
    endianness: Endianness::Little,
};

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

fn frame_fields(origin: SessionOrigin) -> Vec<Field> {
    vec![
        field(
            "session_id",
            1,
            4,
            SemanticClass::SessionId,
            Some(FieldRule::SessionId(SessionIdRule { origin })),
        ),
        field("crc", 6, 2, SemanticClass::Checksum, Some(FieldRule::Checksum(CRC))),
    ]
}

fn message(id: &str, op: u64, request: Option<&str>, origin: SessionOrigin) -> MessageType {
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
        fields: frame_fields(origin),
    }
}

fn spec(origin: SessionOrigin) -> Spec {
    let mut spec = Spec::new(Protocol {
        name: "target-01".to_owned(),
        transport: Transport::Tcp,
        device_role: DeviceRole::Server,
        port: None,
        decryption: None,
    });
    spec.messages = vec![
        message("hello-request", 0x01, None, origin),
        message("hello-response", 0x81, Some("hello-request"), origin),
        message("data-request", 0x02, None, origin),
        message("data-response", 0x82, Some("data-request"), origin),
    ];
    spec
}

/// Quadro com o CRC certo para o corpo.
fn frame(op: u8, session: [u8; 4], body: u8) -> Vec<u8> {
    let mut bytes = vec![op];
    bytes.extend_from_slice(&session);
    bytes.push(body);
    bytes.extend_from_slice(&[0, 0]);
    let crc = CRC.expected(&bytes, 2, 6).unwrap();
    let end = bytes.len() - 2;
    bytes[end..].copy_from_slice(&crc);
    bytes
}

fn recorded(direction: Direction, bytes: Vec<u8>) -> RecordedMessage {
    RecordedMessage { direction, bytes }
}

fn plan(origin: SessionOrigin, session_before_hello: [u8; 4], session_after: [u8; 4]) -> Plan {
    let messages = vec![
        recorded(Direction::ClientToDevice, frame(0x01, session_before_hello, 7)),
        recorded(Direction::DeviceToClient, frame(0x81, session_after, 8)),
        recorded(Direction::ClientToDevice, frame(0x02, session_after, 9)),
        recorded(Direction::DeviceToClient, frame(0x82, session_after, 10)),
    ];
    Plan::build(spec(origin), &Recording::new(messages).unwrap())
        .unwrap()
        .with_session_ids(Arc::new(|sequence, width| {
            let mut id = vec![0xE0; width];
            id[width - 1] = u8::try_from(sequence + 1).unwrap();
            id
        }))
}

fn answer(plan: &Plan, state: &mut camazotz_sim::SessionState, request: &[u8]) -> Response {
    plan.respond(state, request).response.expect("pedido conhecido")
}

fn crc_holds(bytes: &[u8]) -> bool {
    CRC.expected(bytes, 2, 6)
        .is_some_and(|expected| bytes.ends_with(&expected))
}

#[test]
fn client_session_id_is_copied_into_the_response_with_a_valid_crc() {
    let plan = plan(SessionOrigin::Client, [0, 0, 0, 1], [0, 0, 0, 1]);
    let mut state = plan.new_session();
    let reply = answer(&plan, &mut state, &frame(0x01, [0xDE, 0xAD, 0xBE, 0xEF], 7));
    assert_eq!(&reply.bytes[1..5], &[0xDE, 0xAD, 0xBE, 0xEF]);
    assert!(crc_holds(&reply.bytes));
}

#[test]
fn two_connections_keep_their_own_client_session_ids() {
    let plan = plan(SessionOrigin::Client, [0, 0, 0, 1], [0, 0, 0, 1]);
    let (mut first, mut second) = (plan.new_session(), plan.new_session());
    let one = answer(&plan, &mut first, &frame(0x01, [1, 1, 1, 1], 7));
    let two = answer(&plan, &mut second, &frame(0x01, [2, 2, 2, 2], 7));
    let one_again = answer(&plan, &mut first, &frame(0x02, [1, 1, 1, 1], 9));
    assert_eq!(&one.bytes[1..5], &[1, 1, 1, 1]);
    assert_eq!(&two.bytes[1..5], &[2, 2, 2, 2]);
    assert_eq!(&one_again.bytes[1..5], &[1, 1, 1, 1]);
}

#[test]
fn device_assigns_a_new_id_per_connection_and_repeats_it_afterwards() {
    let plan = plan(SessionOrigin::Device, [0; 4], [0xAA, 0xBB, 0xCC, 0xDD]);
    let (mut first, mut second) = (plan.new_session(), plan.new_session());
    let opened = answer(&plan, &mut first, &frame(0x01, [0; 4], 7));
    let other = answer(&plan, &mut second, &frame(0x01, [0; 4], 7));
    assert_ne!(&opened.bytes[1..5], &[0xAA, 0xBB, 0xCC, 0xDD]);
    assert_ne!(&opened.bytes[1..5], &other.bytes[1..5]);
    assert!(crc_holds(&opened.bytes) && crc_holds(&other.bytes));

    let mut id = [0u8; 4];
    id.copy_from_slice(&opened.bytes[1..5]);
    let data = answer(&plan, &mut first, &frame(0x02, id, 9));
    assert_eq!(&data.bytes[1..5], &id);
    assert!(crc_holds(&data.bytes));
}

#[test]
fn device_request_repeating_an_unknown_id_is_still_answered_with_that_id() {
    let plan = plan(SessionOrigin::Device, [0; 4], [0xAA, 0xBB, 0xCC, 0xDD]);
    let mut state = plan.new_session();
    let data = answer(&plan, &mut state, &frame(0x02, [9, 8, 7, 6], 9));
    assert_eq!(&data.bytes[1..5], &[9, 8, 7, 6]);
    assert!(crc_holds(&data.bytes));
}
