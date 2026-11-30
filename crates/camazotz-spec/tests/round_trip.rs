//! Testes de ida e volta do formato JSON, com dados sintéticos gerados aqui.

use camazotz_spec::{
    Confidence, CounterRule, DeviceRole, Direction, Endianness, FallbackReason, FidelityLevel, Field, FieldRule,
    Initiative, InitiativeBasis, MessageActions, MessageRole, MessageType, Opcode, Protocol, ResponseFidelity,
    SCHEMA_VERSION, SemanticClass, SizeRule, SizeSpan, Spec, SpecError, State, StateMachine, StringEncoding,
    Transition, Transport,
};

fn field(name: &str, offset: usize, width: usize, semantics: SemanticClass) -> Field {
    Field {
        name: name.to_owned(),
        offset,
        width,
        endianness: Endianness::Big,
        semantics,
        confidence: Confidence::new(0.9).unwrap(),
        evidence: vec![0, 3, 7],
        rule: None,
        delimiter: None,
        width_from: None,
    }
}

fn request() -> MessageType {
    MessageType {
        id: "read-request".to_owned(),
        opcode: Some(Opcode {
            offset: 0,
            width: 1,
            endianness: Endianness::Big,
            mask: None,
            value: 0x10,
        }),
        type_key: None,
        direction: Direction::ClientToDevice,
        role: MessageRole::Request,
        responds_to: None,
        responds_to_also: Vec::new(),
        answered_opcodes: Vec::new(),
        fidelity: None,
        segmentation: None,
        initiative: None,
        fields: vec![
            field(
                "magic",
                0,
                2,
                SemanticClass::Constant {
                    value: vec![0xca, 0xfe],
                },
            ),
            Field {
                rule: Some(FieldRule::Counter(CounterRule {
                    step: Some(1),
                    wrap: Some(65536),
                    shared_across_types: false,
                })),
                delimiter: None,
                ..field("seq", 2, 2, SemanticClass::Counter)
            },
        ],
    }
}

fn response() -> MessageType {
    MessageType {
        id: "read-response".to_owned(),
        opcode: None,
        type_key: None,
        direction: Direction::DeviceToClient,
        role: MessageRole::Response,
        responds_to: Some("read-request".to_owned()),
        responds_to_also: Vec::new(),
        answered_opcodes: Vec::new(),
        fidelity: Some(ResponseFidelity::fallback(FallbackReason::UnlinkedWrite)),
        segmentation: None,
        initiative: None,
        fields: vec![
            Field {
                rule: Some(FieldRule::Size(SizeRule {
                    span: SizeSpan::AfterField,
                    scale: 1,
                    delta: 0,
                })),
                delimiter: None,
                ..field("length", 0, 2, SemanticClass::Size)
            },
            field("status", 2, 1, SemanticClass::Enumeration { values: vec![0, 1, 7] }),
            field(
                "label",
                3,
                8,
                SemanticClass::String {
                    encoding: StringEncoding::Ascii,
                },
            ),
            field("rest", 11, 4, SemanticClass::Unknown),
        ],
    }
}

fn sample() -> Spec {
    let mut spec = Spec::new(Protocol {
        name: "target-01".to_owned(),
        transport: Transport::Tcp,
        device_role: DeviceRole::Server,
        port: Some(9000),
        decryption: None,
    });
    spec.messages = vec![request(), response()];
    spec
}

#[test]
fn given_a_full_spec_when_serialized_and_read_back_then_it_is_identical() {
    let spec = sample();
    let back = Spec::from_json(&spec.to_json().unwrap()).unwrap();
    assert_eq!(back, spec);
}

#[test]
fn given_a_spec_when_serialized_then_the_schema_version_comes_first() {
    let json = sample().to_json().unwrap();
    let first_key = json.lines().nth(1).unwrap().trim();
    assert_eq!(first_key, format!("\"schema_version\": {SCHEMA_VERSION},"));
}

#[test]
fn given_every_semantic_class_when_serialized_then_each_has_a_class_tag() {
    let json = sample().to_json().unwrap();
    for class in ["constant", "counter", "size", "enumeration", "string", "unknown"] {
        assert!(
            json.contains(&format!("\"class\": \"{class}\"")),
            "missing class {class}"
        );
    }
    assert!(json.contains("\"value\": \"cafe\""));
}

#[test]
fn given_a_fallback_record_when_serialized_then_level_and_reason_are_snake_case() {
    let json = sample().to_json().unwrap();
    assert!(json.contains("\"level\": \"replay\""));
    assert!(json.contains("\"fallback_reason\": \"unlinked_write\""));
}

#[test]
fn given_a_response_without_fallback_when_serialized_then_the_reason_is_omitted() {
    let mut spec = sample();
    spec.messages[1].fidelity = Some(ResponseFidelity::at(FidelityLevel::DynamicFields));
    let json = spec.to_json().unwrap();
    assert!(!json.contains("fallback_reason"));
    assert_eq!(Spec::from_json(&json).unwrap(), spec);
}

#[test]
fn given_an_empty_spec_when_round_tripped_then_it_is_identical() {
    let spec = Spec::new(Protocol {
        name: "target-02".to_owned(),
        transport: Transport::Udp,
        device_role: DeviceRole::Client,
        port: None,
        decryption: None,
    });
    assert_eq!(Spec::from_json(&spec.to_json().unwrap()).unwrap(), spec);
}

#[test]
fn given_a_newer_schema_version_when_read_then_it_is_refused_by_version() {
    let json = r#"{"schema_version": 99, "something_new": true}"#;
    match Spec::from_json(json) {
        Err(SpecError::UnsupportedSchemaVersion { found: 99, supported }) => assert_eq!(supported, SCHEMA_VERSION),
        other => panic!("expected UnsupportedSchemaVersion, got {other:?}"),
    }
}

#[test]
fn given_a_file_without_schema_version_when_read_then_it_is_a_json_error() {
    assert!(matches!(Spec::from_json("{}"), Err(SpecError::Json(_))));
}

#[test]
fn given_confidence_out_of_range_when_read_then_it_is_a_json_error() {
    for bad in ["1.5", "-0.1"] {
        let json = sample().to_json().unwrap().replacen("0.9", bad, 1);
        assert!(
            matches!(Spec::from_json(&json), Err(SpecError::Json(_))),
            "accepted {bad}"
        );
    }
}

#[test]
fn given_the_confidence_limits_when_built_then_zero_and_one_are_accepted_and_nan_is_not() {
    assert!(Confidence::new(0.0).is_ok());
    assert!(Confidence::new(1.0).is_ok());
    assert!(Confidence::new(f64::NAN).is_err());
}

#[test]
fn given_malformed_hex_when_read_then_it_is_a_json_error() {
    for bad in ["cafe0", "zz", "é1"] {
        let json = sample().to_json().unwrap().replace("\"cafe\"", &format!("\"{bad}\""));
        assert!(
            matches!(Spec::from_json(&json), Err(SpecError::Json(_))),
            "accepted {bad}"
        );
    }
}

#[test]
fn given_an_unknown_semantic_class_when_read_then_it_is_a_json_error() {
    let json = sample().to_json().unwrap().replace("\"counter\"", "\"checksum\"");
    assert!(matches!(Spec::from_json(&json), Err(SpecError::Json(_))));
}

fn assert_invalid(spec: &Spec, needle: &str) {
    match spec.validate() {
        Err(SpecError::Invalid(reason)) => assert!(reason.contains(needle), "unexpected reason: {reason}"),
        other => panic!("expected Invalid({needle}), got {other:?}"),
    }
}

#[test]
fn given_duplicate_message_ids_when_validated_then_it_is_invalid() {
    let mut spec = sample();
    spec.messages.push(request());
    assert_invalid(&spec, "duplicate");
}

#[test]
fn given_a_response_to_an_unknown_request_when_validated_then_it_is_invalid() {
    let mut spec = sample();
    spec.messages[1].responds_to = Some("ghost".to_owned());
    assert_invalid(&spec, "unknown message type");
}

#[test]
fn given_responds_to_on_a_request_when_validated_then_it_is_invalid() {
    let mut spec = sample();
    spec.messages[0].responds_to = Some("read-response".to_owned());
    assert_invalid(&spec, "not a response");
}

#[test]
fn given_a_fidelity_record_on_a_request_when_validated_then_it_is_invalid() {
    let mut spec = sample();
    spec.messages[0].fidelity = Some(ResponseFidelity::at(FidelityLevel::Replay));
    assert_invalid(&spec, "not a response");
}

#[test]
fn given_a_fallback_reason_above_replay_when_validated_then_it_is_invalid() {
    let mut spec = sample();
    spec.messages[1].fidelity = Some(ResponseFidelity {
        level: FidelityLevel::DynamicFields,
        fallback_reason: Some(FallbackReason::UnknownRequest),
    });
    assert_invalid(&spec, "fallback reason");
}

#[test]
fn given_a_zero_width_field_when_validated_then_it_is_invalid() {
    let mut spec = sample();
    spec.messages[0].fields[0].width = 0;
    assert_invalid(&spec, "zero width");
}

#[test]
fn given_a_field_that_overflows_the_offset_when_validated_then_it_is_invalid() {
    let mut spec = sample();
    spec.messages[0].fields[0].offset = usize::MAX;
    assert_invalid(&spec, "overflows");
}

#[test]
fn given_an_initiative_on_a_device_message_when_round_tripping_then_it_comes_back_and_a_request_is_rejected() {
    let mut spec = sample();
    let device = spec
        .messages
        .iter()
        .position(|message| message.direction == Direction::DeviceToClient)
        .unwrap();
    spec.messages[device].initiative = Some(Initiative {
        basis: InitiativeBasis::UnsolicitedRepeated,
        evidence: vec![3, 9],
    });
    let json = spec.to_json().unwrap();
    assert!(json.contains("unsolicited_repeated"));
    assert_eq!(Spec::from_json(&json).unwrap(), spec);

    let request = spec
        .messages
        .iter()
        .position(|message| message.direction == Direction::ClientToDevice)
        .unwrap();
    spec.messages[request].initiative = spec.messages[device].initiative.clone();
    assert_invalid(&spec, "not sent by the device");
}

#[test]
fn given_an_invalid_spec_when_serialized_then_nothing_is_written() {
    let mut spec = sample();
    spec.messages[0].fields[0].width = 0;
    assert!(matches!(spec.to_json(), Err(SpecError::Invalid(_))));
}

#[test]
fn given_fidelity_levels_when_compared_then_order_follows_the_level_number() {
    assert!(FidelityLevel::Replay < FidelityLevel::DynamicFields);
    assert!(FidelityLevel::TimingAndEvents < FidelityLevel::Behavior);
}

#[test]
fn field_without_rule_omits_the_key() {
    let json = serde_json::to_string(&field("status", 0, 1, SemanticClass::Unknown)).unwrap();
    assert!(!json.contains("rule"), "{json}");
}

#[test]
fn field_written_before_the_rule_key_still_reads() {
    let json =
        r#"{"name":"seq","offset":0,"width":2,"endianness":"big","class":"counter","confidence":0.9,"evidence":[1]}"#;
    let field: Field = serde_json::from_str(json).unwrap();
    assert_eq!(field.rule, None);
}

fn with_states(transitions: Vec<Transition>) -> Spec {
    let mut spec = sample();
    spec.states = Some(StateMachine {
        initial: "s0".to_owned(),
        k: 2,
        sessions: 2,
        confidence: Confidence::new(0.5).unwrap(),
        states: ["s0", "s1"]
            .iter()
            .map(|id| State {
                id: (*id).to_owned(),
                tags: Vec::new(),
                ends: 0,
            })
            .collect(),
        transitions,
        notes: Vec::new(),
    });
    spec
}

fn transition(from: &str, message_type: &str) -> Transition {
    Transition {
        from: from.to_owned(),
        to: "s1".to_owned(),
        message_type: message_type.to_owned(),
        direction: Direction::ClientToDevice,
        count: 2,
        evidence: vec![0, 1],
        tags: Vec::new(),
    }
}

#[test]
fn given_a_spec_with_states_when_serialized_and_read_back_then_it_is_identical() {
    let spec = with_states(vec![transition("s0", "read-request")]);
    spec.validate().unwrap();
    assert_eq!(Spec::from_json(&spec.to_json().unwrap()).unwrap(), spec);
}

#[test]
fn given_a_spec_without_states_when_serialized_then_the_section_is_omitted() {
    assert!(!sample().to_json().unwrap().contains("\"states\""));
}

#[test]
fn given_a_transition_with_an_unknown_message_type_when_validated_then_it_is_invalid() {
    assert_invalid(&with_states(vec![transition("s0", "ghost")]), "unknown message type");
}

#[test]
fn given_an_initial_state_that_does_not_exist_when_validated_then_it_is_invalid() {
    let mut spec = with_states(vec![transition("s0", "read-request")]);
    spec.states.as_mut().unwrap().initial = "s9".to_owned();
    assert_invalid(&spec, "initial state");
}

#[test]
fn given_two_transitions_for_the_same_state_and_type_when_validated_then_it_is_invalid() {
    let spec = with_states(vec![transition("s0", "read-request"), transition("s0", "read-request")]);
    assert_invalid(&spec, "two transitions");
}

#[test]
fn given_a_transition_to_an_unknown_state_when_validated_then_it_is_invalid() {
    let mut bad = transition("s0", "read-request");
    bad.to = "s7".to_owned();
    assert_invalid(&with_states(vec![bad]), "unknown state");
}

#[test]
fn given_a_transition_with_the_wrong_direction_when_validated_then_it_is_invalid() {
    let mut bad = transition("s0", "read-request");
    bad.direction = Direction::DeviceToClient;
    assert_invalid(&with_states(vec![bad]), "direction");
}

#[test]
fn given_a_spec_without_timing_then_the_key_is_omitted_and_an_old_file_still_loads() {
    let spec = sample();
    let json = spec.to_json().unwrap();
    assert!(!json.contains("\"timing\""));
    assert!(Spec::from_json(&json).unwrap().timing.is_none());
}

#[test]
fn given_a_timing_model_when_round_tripped_then_it_is_identical_and_unknown_types_are_refused() {
    use camazotz_spec::{DurationStats, TimingModel, TypeTiming};
    let stats = DurationStats::from_samples(&[100.0, 110.0, 90.0]).unwrap();
    let mut spec = sample();
    let id = spec.messages[0].id.clone();
    spec.timing = Some(TimingModel {
        types: vec![TypeTiming {
            message: id,
            interval: Some(stats),
            response_time: None,
        }],
        idle_timeout: None,
        reconnect_delay: Some(stats),
    });
    assert_eq!(Spec::from_json(&spec.to_json().unwrap()).unwrap(), spec);
    spec.timing.as_mut().unwrap().types[0].message = "no-such-type".to_owned();
    assert!(spec.validate().is_err());
}

fn actions_for(message: &str, names: &[&str]) -> MessageActions {
    MessageActions {
        message: message.to_owned(),
        actions: names.iter().map(|n| (*n).to_owned()).collect(),
    }
}

#[test]
fn given_a_spec_with_actions_when_serialized_and_read_back_then_they_survive() {
    let mut spec = sample();
    spec.actions = vec![actions_for("read-request", &["login", "poll"])];
    let back = Spec::from_json(&spec.to_json().unwrap()).unwrap();
    assert_eq!(back.actions, spec.actions);
}

#[test]
fn given_a_spec_without_actions_when_serialized_then_the_key_is_absent_and_it_still_loads() {
    let json = sample().to_json().unwrap();
    assert!(!json.contains("\"actions\""));
    assert!(Spec::from_json(&json).unwrap().actions.is_empty());
}

#[test]
fn given_actions_naming_an_unknown_message_when_validated_then_the_spec_is_rejected() {
    let mut spec = sample();
    spec.actions = vec![actions_for("no-such-message", &["login"])];
    assert!(matches!(spec.validate(), Err(SpecError::Invalid(_))));
}

#[test]
fn given_actions_repeating_a_message_when_validated_then_the_spec_is_rejected() {
    let mut spec = sample();
    spec.actions = vec![
        actions_for("read-request", &["login"]),
        actions_for("read-request", &["poll"]),
    ];
    assert!(matches!(spec.validate(), Err(SpecError::Invalid(_))));
}

#[test]
fn given_an_empty_action_name_when_validated_then_the_spec_is_rejected() {
    let mut spec = sample();
    spec.actions = vec![actions_for("read-request", &[""])];
    assert!(matches!(spec.validate(), Err(SpecError::Invalid(_))));
}

/// Especificação com um campo cuja largura vem do campo anterior.
fn with_width_from(source: usize) -> Spec {
    let mut spec = sample();
    let fields = &mut spec.messages[0].fields;
    let (first, last) = (fields[0].offset, fields.len() - 1);
    assert!(last > 0 && first == 0);
    fields[last].width_from = Some(source);
    spec
}

#[test]
fn given_a_width_taken_from_an_earlier_field_when_serialized_and_read_back_then_it_is_identical() {
    let spec = with_width_from(0);
    let json = spec.to_json().unwrap();
    assert!(json.contains("\"width_from\": 0"));
    assert_eq!(Spec::from_json(&json).unwrap(), spec);
}

#[test]
fn given_a_spec_with_width_from_when_read_by_an_older_reader_then_the_field_still_loads() {
    // O leitor antigo é o modelo de `Field` sem a chave: o serde ignora o que não conhece.
    #[derive(serde::Deserialize)]
    struct OldField {
        offset: usize,
        width: usize,
    }
    let spec = with_width_from(0);
    let field = spec.messages[0].fields.last().unwrap();
    let old: OldField = serde_json::from_str(&serde_json::to_string(field).unwrap()).unwrap();
    assert_eq!((old.offset, old.width), (field.offset, field.width));
}

#[test]
fn given_a_width_from_that_is_not_an_earlier_field_when_validating_then_the_spec_is_invalid() {
    let last = sample().messages[0].fields.len() - 1;
    assert!(matches!(with_width_from(last).validate(), Err(SpecError::Invalid(_))));
}
