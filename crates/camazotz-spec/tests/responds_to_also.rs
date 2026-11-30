//! `responds_to_also`: um tipo de resposta que responde a vários tipos de pedido. O campo é opcional e aditivo.

use camazotz_spec::{
    Confidence, DeviceRole, Direction, Endianness, Field, MessageRole, MessageType, Protocol, SemanticClass, Spec,
    SpecError, Transport,
};

fn field(name: &str, offset: usize) -> Field {
    Field {
        name: name.to_owned(),
        offset,
        width: 1,
        endianness: Endianness::Big,
        semantics: SemanticClass::Unknown,
        confidence: Confidence::new(0.5).unwrap(),
        evidence: vec![],
        rule: None,
        delimiter: None,
        width_from: None,
    }
}

fn message(id: &str, role: MessageRole, responds_to: Option<&str>, also: &[&str]) -> MessageType {
    MessageType {
        id: id.to_owned(),
        opcode: None,
        type_key: None,
        direction: match role {
            MessageRole::Request => Direction::ClientToDevice,
            MessageRole::Response => Direction::DeviceToClient,
        },
        role,
        responds_to: responds_to.map(str::to_owned),
        responds_to_also: also.iter().map(|id| (*id).to_owned()).collect(),
        answered_opcodes: Vec::new(),
        fidelity: None,
        segmentation: None,
        initiative: None,
        fields: vec![field("a", 0)],
    }
}

fn spec(messages: Vec<MessageType>) -> Spec {
    let mut spec = Spec::new(Protocol {
        name: "target-01".to_owned(),
        transport: Transport::Tcp,
        device_role: DeviceRole::Server,
        port: None,
        decryption: None,
    });
    spec.messages = messages;
    spec
}

fn rejected(messages: Vec<MessageType>) -> String {
    match spec(messages).validate() {
        Err(SpecError::Invalid(reason)) => reason,
        other => panic!("expected an invalid specification, got {other:?}"),
    }
}

fn requests() -> Vec<MessageType> {
    vec![
        message("get", MessageRole::Request, None, &[]),
        message("set", MessageRole::Request, None, &[]),
    ]
}

#[test]
fn given_an_old_spec_without_the_field_when_loaded_then_it_reads_and_serializes_unchanged() {
    // Especificação gravada antes do campo existir: nenhuma chave `responds_to_also`.
    let old = r#"{
  "schema_version": 1,
  "protocol": {"name": "target-01", "transport": "tcp", "device_role": "server"},
  "messages": [
    {"id": "get", "direction": "client_to_device", "role": "request", "fields": []},
    {"id": "get-reply", "direction": "device_to_client", "role": "response", "responds_to": "get", "fields": []}
  ]
}"#;
    let loaded = Spec::from_json(old).expect("an old specification still loads");
    assert!(loaded.messages[1].responds_to_also.is_empty());
    let written = loaded.to_json().expect("serializes");
    assert!(!written.contains("responds_to_also"), "{written}");
    assert_eq!(Spec::from_json(&written).expect("reads back"), loaded);
}

#[test]
fn given_a_response_for_many_requests_when_round_tripped_then_it_is_identical() {
    let original = spec(vec![
        requests().remove(0),
        requests().remove(1),
        message("reply", MessageRole::Response, Some("get"), &["set"]),
    ]);
    let json = original.to_json().expect("valid");
    assert!(json.contains("\"responds_to_also\""), "{json}");
    assert_eq!(Spec::from_json(&json).expect("reads back"), original);
}

#[test]
fn given_a_response_for_many_requests_then_it_answers_each_of_them_and_no_other() {
    let reply = message("reply", MessageRole::Response, Some("get"), &["set"]);
    assert!(reply.answers("get"));
    assert!(reply.answers("set"));
    assert!(!reply.answers("reply"));
    assert_eq!(reply.request_ids().collect::<Vec<_>>(), ["get", "set"]);
    let single = message("one", MessageRole::Response, Some("get"), &[]);
    assert_eq!(single.request_ids().collect::<Vec<_>>(), ["get"]);
    assert_eq!(
        message("none", MessageRole::Response, None, &[]).request_ids().count(),
        0
    );
}

#[test]
fn given_an_unknown_request_in_the_list_when_validating_then_it_is_rejected() {
    let mut all = requests();
    all.push(message("reply", MessageRole::Response, Some("get"), &["ghost"]));
    assert!(rejected(all).contains("unknown message type `ghost`"));
}

#[test]
fn given_a_response_in_the_list_when_validating_then_it_is_rejected() {
    let mut all = requests();
    all.push(message("other", MessageRole::Response, Some("get"), &[]));
    all.push(message("reply", MessageRole::Response, Some("get"), &["other"]));
    assert!(rejected(all).contains("not a request in the opposite direction"));
}

#[test]
fn given_a_request_of_the_same_direction_in_the_list_when_validating_then_it_is_rejected() {
    let mut all = requests();
    all.push(message("reply", MessageRole::Response, Some("get"), &["set"]));
    let wrong = all.iter_mut().find(|message| message.id == "set").unwrap();
    wrong.direction = Direction::DeviceToClient;
    assert!(rejected(all).contains("not a request in the opposite direction"));
}

#[test]
fn given_the_field_without_a_primary_link_when_validating_then_it_is_rejected() {
    let mut all = requests();
    all.push(message("reply", MessageRole::Response, None, &["set"]));
    assert!(rejected(all).contains("no `responds_to`"));
}

#[test]
fn given_the_field_on_a_request_when_validating_then_it_is_rejected() {
    let mut all = requests();
    all.push(message("odd", MessageRole::Request, None, &["get"]));
    assert!(rejected(all).contains("is not a response"));
}

#[test]
fn given_a_repeated_request_in_the_list_when_validating_then_it_is_rejected() {
    let mut all = requests();
    all.push(message("reply", MessageRole::Response, Some("get"), &["set", "set"]));
    assert!(rejected(all).contains("more than once"));
    let mut again = requests();
    again.push(message("reply", MessageRole::Response, Some("get"), &["get"]));
    assert!(rejected(again).contains("more than once"));
}

#[test]
fn given_an_echo_missing_in_one_of_the_requests_when_validating_then_it_is_rejected() {
    use camazotz_spec::{EchoRule, FieldRule};
    let mut all = requests();
    // O pedido `set` só tem o campo 0; o eco do campo 1 existe em `get` e não existe em `set`.
    all[0].fields.push(field("b", 1));
    let mut reply = message("reply", MessageRole::Response, Some("get"), &["set"]);
    reply.fields[0].rule = Some(FieldRule::Echo(EchoRule { request_field: 1 }));
    all.push(reply);
    assert!(rejected(all).contains("echoes request field 1 that does not exist"));
}

fn masked_request(answered: &[u64]) -> MessageType {
    let mut request = message("publish", MessageRole::Request, None, &[]);
    request.opcode = Some(camazotz_spec::Opcode {
        offset: 0,
        width: 1,
        endianness: Endianness::Big,
        mask: Some(0xf0),
        value: 0x30,
    });
    request.answered_opcodes = answered.to_vec();
    request
}

#[test]
fn given_answered_opcodes_on_a_masked_request_when_round_tripped_then_it_is_identical() {
    let original = spec(vec![masked_request(&[0x32, 0x33])]);
    let json = original.to_json().expect("valid");
    assert!(json.contains("\"answered_opcodes\""), "{json}");
    assert_eq!(Spec::from_json(&json).expect("reads back"), original);
}

#[test]
fn given_no_answered_opcodes_when_serialized_then_the_key_is_absent() {
    let json = spec(vec![masked_request(&[])]).to_json().expect("valid");
    assert!(!json.contains("answered_opcodes"), "{json}");
}

#[test]
fn given_answered_opcodes_without_a_mask_when_validating_then_it_is_rejected() {
    let mut request = masked_request(&[0x30]);
    request.opcode.as_mut().unwrap().mask = None;
    assert!(rejected(vec![request]).contains("no masked opcode"));
}

#[test]
fn given_an_answered_opcode_outside_the_type_when_validating_then_it_is_rejected() {
    assert!(rejected(vec![masked_request(&[0x42])]).contains("does not match"));
}

#[test]
fn given_answered_opcodes_on_a_response_when_validating_then_it_is_rejected() {
    let mut response = message("reply", MessageRole::Response, None, &[]);
    response.answered_opcodes = vec![0x30];
    assert!(rejected(vec![response]).contains("is not a request"));
}
