//! Ordem de montagem da resposta com tudo ao mesmo tempo: eco delimitado de largura nova, corpo JSON regenerado
//! (epoch e eco no corpo), tamanho recalculado e CRC por último.
//!
//! Pedido: `01 | endpoint | 00 | corpo JSON | 04`.
//! Resposta: `01 | tamanho:5 (depois do campo) | endpoint | 00 | corpo JSON | crc:2 (Modbus, little-endian)`.

use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use camazotz_sim::{Plan, PlanClock, RecordedMessage, Recording};
use camazotz_spec::{
    BodySchema, ChecksumAlgorithm, ChecksumPosition, ChecksumRule, Confidence, CrcParams, DeviceRole, Direction,
    EchoRule, Endianness, Field, FieldRule, JsonClass, JsonField, JsonTimestampFormat, JsonType, MessageBody,
    MessageRole, MessageType, Protocol, SemanticClass, SizeRule, SizeSpan, Spec, Transport,
};

/// 2024-02-29 13:05:09 UTC.
const NOW_SECONDS: u64 = 1_709_211_909;
const RECORDED_ENDPOINT: &str = "50001";
const RECORDED_ID: &str = "r1";
const CRC: ChecksumRule = ChecksumRule {
    algorithm: ChecksumAlgorithm::Crc(CrcParams::CRC16_MODBUS),
    start: 0,
    position: ChecksumPosition::End,
    endianness: Endianness::Little,
};

fn request_body(id: &str) -> String {
    format!(r#"{{"id":"{id}"}}"#)
}

fn response_body(epoch: u64, echo: &str) -> String {
    format!(r#"{{"epoch":{epoch},"echo":"{echo}"}}"#)
}

fn request(endpoint: &str, id: &str) -> Vec<u8> {
    [
        &[0x01][..],
        endpoint.as_bytes(),
        &[0],
        request_body(id).as_bytes(),
        &[0x04],
    ]
    .concat()
}

fn response(endpoint: &str, body: &str) -> Vec<u8> {
    let after = endpoint.len() + 1 + body.len() + 2;
    let mut bytes = [
        &[0x01][..],
        format!("{after:05}").as_bytes(),
        endpoint.as_bytes(),
        &[0],
        body.as_bytes(),
    ]
    .concat();
    let crc = CRC.algorithm.compute(&bytes);
    bytes.extend_from_slice(&camazotz_spec::encode_value(crc, 2, Endianness::Little));
    bytes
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

fn message(id: &str, direction: Direction, role: MessageRole, fields: Vec<Field>) -> MessageType {
    MessageType {
        id: id.to_owned(),
        opcode: None,
        direction,
        role,
        responds_to: (role == MessageRole::Response).then(|| "ask".to_owned()),
        responds_to_also: Vec::new(),
        answered_opcodes: Vec::new(),
        type_key: None,
        fidelity: None,
        segmentation: None,
        initiative: None,
        fields,
    }
}

fn json_field(path: &str, json_type: JsonType, semantics: JsonClass) -> JsonField {
    JsonField {
        path: path.to_owned(),
        json_type,
        optional: false,
        range: None,
        length: None,
        semantics,
        confidence: Confidence::new(1.0).unwrap(),
        evidence: Vec::new(),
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
    let recorded_body = response_body(1_700_000_000, RECORDED_ID);
    let mut endpoint_in = field("endpoint", 1, RECORDED_ENDPOINT.len(), SemanticClass::Volatile, None);
    endpoint_in.delimiter = Some(0);
    let mut body_in = field(
        "body",
        2 + RECORDED_ENDPOINT.len(),
        request_body(RECORDED_ID).len(),
        SemanticClass::Volatile,
        None,
    );
    body_in.delimiter = Some(0x04);
    let mut endpoint_out = field(
        "endpoint",
        6,
        RECORDED_ENDPOINT.len(),
        SemanticClass::Echo,
        Some(FieldRule::Echo(EchoRule { request_field: 1 })),
    );
    endpoint_out.delimiter = Some(0);
    let body_at = 6 + RECORDED_ENDPOINT.len() + 1;
    spec.messages = vec![
        message(
            "ask",
            Direction::ClientToDevice,
            MessageRole::Request,
            vec![constant("start", 0, &[0x01]), endpoint_in, body_in],
        ),
        message(
            "answer",
            Direction::DeviceToClient,
            MessageRole::Response,
            vec![
                constant("start", 0, &[0x01]),
                field(
                    "size",
                    1,
                    5,
                    SemanticClass::Size,
                    Some(FieldRule::Size(SizeRule {
                        span: SizeSpan::AfterField,
                        scale: 1,
                        delta: 0,
                    })),
                ),
                endpoint_out,
                constant("body", body_at, recorded_body.as_bytes()),
                field(
                    "crc",
                    body_at + recorded_body.len(),
                    2,
                    SemanticClass::Checksum,
                    Some(FieldRule::Checksum(CRC)),
                ),
            ],
        ),
    ];
    spec.bodies = vec![
        MessageBody {
            message: "ask".to_owned(),
            field: 2,
            schema: BodySchema::Json {
                fields: vec![json_field("$.id", JsonType::String, JsonClass::Volatile)],
            },
        },
        MessageBody {
            message: "answer".to_owned(),
            field: 3,
            schema: BodySchema::Json {
                fields: vec![
                    json_field(
                        "$.epoch",
                        JsonType::Integer,
                        JsonClass::Timestamp {
                            format: JsonTimestampFormat::EpochSeconds,
                        },
                    ),
                    json_field(
                        "$.echo",
                        JsonType::String,
                        JsonClass::Echo {
                            request_path: "$.id".to_owned(),
                        },
                    ),
                ],
            },
        },
    ];
    spec
}

fn plan() -> Plan {
    let recording = Recording::new(vec![
        RecordedMessage {
            direction: Direction::ClientToDevice,
            bytes: request(RECORDED_ENDPOINT, RECORDED_ID),
        },
        RecordedMessage {
            direction: Direction::DeviceToClient,
            bytes: response(RECORDED_ENDPOINT, &response_body(1_700_000_000, RECORDED_ID)),
        },
    ])
    .unwrap();
    let clock: PlanClock = Arc::new(|| UNIX_EPOCH + Duration::from_secs(NOW_SECONDS));
    Plan::build(spec(), &recording).unwrap().with_clock(clock)
}

fn answer(plan: &Plan, request: &[u8]) -> Vec<u8> {
    let mut state = plan.new_session();
    plan.respond(&mut state, request).response.expect("resposta").bytes
}

#[test]
fn given_the_recorded_request_when_responding_then_the_plan_reproduces_the_recording() {
    let plan = plan();
    assert!(plan.unreproduced_types().is_empty(), "{:?}", plan.unreproduced_types());
}

#[test]
fn given_a_wider_endpoint_and_a_new_id_when_responding_then_echo_body_size_and_crc_agree() {
    let plan = plan();
    let bytes = answer(&plan, &request("endpoint-long-17", "req-22"));
    let expected = response("endpoint-long-17", &response_body(NOW_SECONDS, "req-22"));
    assert_eq!(String::from_utf8_lossy(&bytes), String::from_utf8_lossy(&expected));
    assert_eq!(bytes, expected);
}

#[test]
fn given_a_narrower_endpoint_when_responding_then_the_shorter_message_keeps_size_and_crc_exact() {
    let plan = plan();
    let bytes = answer(&plan, &request("7", "r1"));
    assert_eq!(bytes, response("7", &response_body(NOW_SECONDS, "r1")));
}

#[test]
fn given_the_recorded_endpoint_width_when_responding_then_only_the_body_and_crc_change() {
    let plan = plan();
    let bytes = answer(&plan, &request(RECORDED_ENDPOINT, "abcdef"));
    assert_eq!(
        bytes,
        response(RECORDED_ENDPOINT, &response_body(NOW_SECONDS, "abcdef"))
    );
}
