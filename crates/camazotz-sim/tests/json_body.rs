//! Corpo JSON com campos dinâmicos: o simulador reescreve o epoch, o ISO, o contador e o eco, e o tamanho decimal
//! do corpo acompanha.
//!
//! Pedido: `Q | corpo JSON`. Resposta: `R | tamanho:3 (decimal ASCII) | corpo JSON | 04`.

use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use camazotz_sim::{Plan, PlanClock, RecordedMessage, Recording};
use camazotz_spec::{
    BodySchema, Confidence, DeviceRole, Direction, Endianness, FallbackReason, Field, JsonClass, JsonField,
    JsonTimestampFormat, JsonType, MessageBody, MessageRole, MessageType, Protocol, SemanticClass, Spec, Transport,
};

/// 2024-02-29 13:05:09 UTC.
const NOW_SECONDS: u64 = 1_709_211_909;
const RECORDED_REQUEST: &[u8] = br#"Q{"id":"r1"}"#;
const RECORDED_BODY: &str =
    r#"{"epoch":1700000000,"at":"2025-03-01T12:30:45Z","seq":9,"echo":"r1","note":"  ab  ","fixed":7}"#;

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

fn constant(name: &str, offset: usize, bytes: &[u8]) -> Field {
    field(
        name,
        offset,
        bytes.len(),
        SemanticClass::Constant { value: bytes.to_vec() },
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

fn response_bytes(body: &str) -> Vec<u8> {
    let mut bytes = format!("R{:03}{body}", body.len()).into_bytes();
    bytes.push(0x04);
    bytes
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

fn spec(response_fields: Vec<JsonField>) -> Spec {
    let mut spec = Spec::new(Protocol {
        name: "target-01".to_owned(),
        transport: Transport::Tcp,
        device_role: DeviceRole::Server,
        port: None,
        decryption: None,
    });
    let body_width = RECORDED_BODY.len();
    spec.messages = vec![
        message(
            "ask",
            Direction::ClientToDevice,
            MessageRole::Request,
            vec![
                constant("start", 0, b"Q"),
                field("body", 1, RECORDED_REQUEST.len() - 1, SemanticClass::Volatile),
            ],
        ),
        message(
            "answer",
            Direction::DeviceToClient,
            MessageRole::Response,
            vec![
                constant("start", 0, b"R"),
                field("size", 1, 3, SemanticClass::Size),
                constant("body", 4, RECORDED_BODY.as_bytes()),
                constant("end", 4 + body_width, &[0x04]),
            ],
        ),
    ];
    spec.bodies = vec![
        MessageBody {
            message: "ask".to_owned(),
            field: 1,
            schema: BodySchema::Json {
                fields: vec![json_field("$.id", JsonType::String, JsonClass::Volatile)],
            },
        },
        MessageBody {
            message: "answer".to_owned(),
            field: 2,
            schema: BodySchema::Json {
                fields: response_fields,
            },
        },
    ];
    spec
}

fn dynamic_fields() -> Vec<JsonField> {
    vec![
        json_field(
            "$.epoch",
            JsonType::Integer,
            JsonClass::Timestamp {
                format: JsonTimestampFormat::EpochSeconds,
            },
        ),
        json_field(
            "$.at",
            JsonType::String,
            JsonClass::Timestamp {
                format: JsonTimestampFormat::Iso8601,
            },
        ),
        json_field("$.seq", JsonType::Integer, JsonClass::Counter { step: None }),
        json_field(
            "$.echo",
            JsonType::String,
            JsonClass::Echo {
                request_path: "$.id".to_owned(),
            },
        ),
        json_field("$.fixed", JsonType::Integer, JsonClass::Constant { value: 7.into() }),
    ]
}

fn recording() -> Recording {
    Recording::new(vec![
        RecordedMessage {
            direction: Direction::ClientToDevice,
            bytes: RECORDED_REQUEST.to_vec(),
        },
        RecordedMessage {
            direction: Direction::DeviceToClient,
            bytes: response_bytes(RECORDED_BODY),
        },
    ])
    .unwrap()
}

fn clock(seconds: u64) -> PlanClock {
    Arc::new(move || UNIX_EPOCH + Duration::from_secs(seconds))
}

fn plan_with(fields: Vec<JsonField>) -> Plan {
    Plan::build(spec(fields), &recording())
        .unwrap()
        .with_clock(clock(NOW_SECONDS))
}

fn answer(plan: &Plan, state: &mut camazotz_sim::SessionState, request: &[u8]) -> Vec<u8> {
    plan.respond(state, request).response.expect("resposta").bytes
}

fn body_of(response: &[u8]) -> &str {
    std::str::from_utf8(&response[4..response.len() - 1]).unwrap()
}

#[test]
fn given_a_json_body_when_the_plan_loads_then_it_reproduces_the_recording() {
    let plan = plan_with(dynamic_fields());
    assert!(plan.unreproduced_types().is_empty(), "{:?}", plan.unreproduced_types());
}

#[test]
fn given_an_epoch_and_an_iso_stamp_when_responding_then_both_carry_the_current_time() {
    let plan = plan_with(dynamic_fields());
    let mut state = plan.new_session();
    let response = answer(&plan, &mut state, RECORDED_REQUEST);
    let body = body_of(&response);
    assert!(body.contains(r#""epoch":1709211909"#), "{body}");
    assert!(body.contains(r#""at":"2024-02-29T13:05:09Z""#), "{body}");
}

#[test]
fn given_a_counter_that_gains_a_digit_when_responding_then_the_size_follows_the_new_body() {
    let plan = plan_with(dynamic_fields());
    let mut state = plan.new_session();
    let first = answer(&plan, &mut state, RECORDED_REQUEST);
    let second = answer(&plan, &mut state, RECORDED_REQUEST);
    assert!(body_of(&first).contains(r#""seq":9,"#));
    assert!(body_of(&second).contains(r#""seq":10,"#));
    assert_eq!(second.len(), first.len() + 1);
    let size: usize = std::str::from_utf8(&second[1..4]).unwrap().parse().unwrap();
    assert_eq!(size, body_of(&second).len());
    assert_eq!(second.last(), Some(&0x04), "o terminador acompanha o corpo");
}

#[test]
fn given_another_request_value_when_responding_then_the_body_echoes_it() {
    let plan = plan_with(dynamic_fields());
    let mut state = plan.new_session();
    let response = answer(&plan, &mut state, br#"Q{"id":"r2"}"#);
    assert!(body_of(&response).contains(r#""echo":"r2""#), "{}", body_of(&response));
}

#[test]
fn given_a_response_when_rewriting_then_key_order_and_padding_stay_as_recorded() {
    let plan = plan_with(dynamic_fields());
    let mut state = plan.new_session();
    let response = answer(&plan, &mut state, RECORDED_REQUEST);
    let body = body_of(&response);
    let keys: Vec<&str> = ["epoch", "at", "seq", "echo", "note", "fixed"]
        .into_iter()
        .filter(|key| body.contains(&format!("\"{key}\"")))
        .collect();
    assert_eq!(keys, ["epoch", "at", "seq", "echo", "note", "fixed"]);
    assert!(body.contains(r#""note":"  ab  ""#));
    assert!(body.ends_with(r#""fixed":7}"#));
}

#[test]
fn given_a_clock_that_moves_when_responding_then_the_epoch_moves_with_it() {
    let plan = plan_with(dynamic_fields()).with_clock(clock(NOW_SECONDS + 60));
    let mut state = plan.new_session();
    let response = answer(&plan, &mut state, RECORDED_REQUEST);
    assert!(body_of(&response).contains(r#""epoch":1709211969"#));
}

#[test]
fn given_a_body_without_dynamic_paths_when_responding_then_it_is_repeated_as_recorded() {
    let plan = plan_with(vec![json_field(
        "$.fixed",
        JsonType::Integer,
        JsonClass::Constant { value: 7.into() },
    )]);
    let mut state = plan.new_session();
    let response = answer(&plan, &mut state, RECORDED_REQUEST);
    assert_eq!(response, response_bytes(RECORDED_BODY));
}

#[test]
fn given_an_epoch_path_that_is_a_string_in_the_recording_when_responding_then_it_repeats_the_recording_with_the_reason()
{
    let wrong = vec![json_field(
        "$.echo",
        JsonType::String,
        JsonClass::Timestamp {
            format: JsonTimestampFormat::EpochSeconds,
        },
    )];
    let plan = plan_with(wrong);
    let mut state = plan.new_session();
    let response = plan.respond(&mut state, RECORDED_REQUEST).response.expect("resposta");
    assert_eq!(response.bytes, response_bytes(RECORDED_BODY));
    assert_eq!(
        response.fidelity.fallback_reason,
        Some(FallbackReason::PlanDidNotReproduce)
    );
}

fn offset_fields(seconds: i64) -> Vec<JsonField> {
    let mut fields = dynamic_fields();
    fields[1].semantics = JsonClass::TimestampOffset {
        format: JsonTimestampFormat::Iso8601,
        offset_from: "$.epoch".to_owned(),
        seconds,
    };
    fields
}

#[test]
fn given_a_stamp_at_a_constant_offset_from_another_when_responding_then_the_difference_is_kept() {
    for (seconds, expected) in [(-10_800, "2024-02-29T10:05:09Z"), (86_400, "2024-03-01T13:05:09Z")] {
        let plan = plan_with(offset_fields(seconds));
        assert!(plan.unreproduced_types().is_empty(), "{:?}", plan.unreproduced_types());
        let mut state = plan.new_session();
        let response = answer(&plan, &mut state, RECORDED_REQUEST);
        let body = body_of(&response);
        assert!(body.contains(r#""epoch":1709211909"#), "{body}");
        assert!(body.contains(&format!(r#""at":"{expected}""#)), "{body}");
    }
}

#[test]
fn given_an_offset_from_a_path_that_is_no_timestamp_when_validated_then_the_spec_is_rejected() {
    let mut fields = offset_fields(-10_800);
    fields[1].semantics = JsonClass::TimestampOffset {
        format: JsonTimestampFormat::Iso8601,
        offset_from: "$.seq".to_owned(),
        seconds: -10_800,
    };
    assert!(spec(fields).validate().is_err());
}
