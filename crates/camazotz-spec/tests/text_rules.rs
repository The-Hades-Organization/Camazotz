//! Classes e regras de eco, timestamp textual e texto volátil: ida e volta do JSON e validação do eco.

use camazotz_spec::{
    Confidence, DeviceRole, Direction, EchoRule, Endianness, Field, FieldRule, MessageRole, MessageType, Protocol,
    SemanticClass, Spec, SpecError, TimestampFormat, TimestampRule, Transport,
};

fn field(name: &str, semantics: SemanticClass, rule: Option<FieldRule>) -> Field {
    Field {
        name: name.to_owned(),
        offset: 0,
        width: 6,
        endianness: Endianness::Big,
        semantics,
        confidence: Confidence::new(0.9).unwrap(),
        evidence: vec![0, 1],
        rule,
        delimiter: None,
        width_from: None,
    }
}

fn message(id: &str, role: MessageRole, responds_to: Option<&str>, fields: Vec<Field>) -> MessageType {
    MessageType {
        id: id.to_owned(),
        opcode: None,
        direction: if role == MessageRole::Request {
            Direction::ClientToDevice
        } else {
            Direction::DeviceToClient
        },
        role,
        responds_to: responds_to.map(str::to_owned),
        responds_to_also: Vec::new(),
        answered_opcodes: Vec::new(),
        type_key: None,
        fidelity: None,
        segmentation: None,
        initiative: None,
        fields,
    }
}

fn spec_with_echo(request_field: usize) -> Spec {
    let mut spec = Spec::new(Protocol {
        name: "target-01".to_owned(),
        transport: Transport::Tcp,
        device_role: DeviceRole::Server,
        port: Some(9000),
        decryption: None,
    });
    spec.messages = vec![
        message(
            "request",
            MessageRole::Request,
            None,
            vec![
                field("address", SemanticClass::Volatile, None),
                field("id", SemanticClass::Unknown, None),
            ],
        ),
        message(
            "response",
            MessageRole::Response,
            Some("request"),
            vec![
                field(
                    "id",
                    SemanticClass::Echo,
                    Some(FieldRule::Echo(EchoRule { request_field })),
                ),
                field(
                    "date",
                    SemanticClass::Timestamp,
                    Some(FieldRule::Timestamp(TimestampRule {
                        format: TimestampFormat::DateDmy,
                    })),
                ),
            ],
        ),
    ];
    spec
}

#[test]
fn given_echo_timestamp_and_volatile_fields_when_round_tripping_then_the_spec_comes_back_equal() {
    let spec = spec_with_echo(1);
    let json = spec.to_json().unwrap();
    assert_eq!(Spec::from_json(&json).unwrap(), spec);
}

#[test]
fn given_the_new_classes_and_rules_when_serialized_then_they_use_the_documented_names() {
    let json = spec_with_echo(1).to_json().unwrap();
    for needle in [
        "\"class\": \"echo\"",
        "\"class\": \"timestamp\"",
        "\"class\": \"volatile\"",
        "\"kind\": \"echo\"",
        "\"request_field\": 1",
        "\"kind\": \"timestamp\"",
        "\"format\": \"date_dmy\"",
    ] {
        assert!(json.contains(needle), "faltou {needle}");
    }
}

#[test]
fn given_an_echo_of_a_request_field_that_does_not_exist_when_validating_then_it_is_rejected() {
    let error = spec_with_echo(2).validate().unwrap_err();
    assert!(matches!(error, SpecError::Invalid(reason) if reason.contains("echoes request field 2")));
}

#[test]
fn given_an_echo_in_a_message_without_responds_to_when_validating_then_it_is_rejected() {
    let mut spec = spec_with_echo(0);
    spec.messages[1].responds_to = None;
    assert!(matches!(spec.validate(), Err(SpecError::Invalid(_))));
}
