//! A resposta sai com o corpo do recurso pedido: protocolo sintético de texto com um só tipo de pedido, cujo caminho
//! (ecoado pela resposta) seleciona o corpo.
//!
//! Pedido: `01 | id:6 | caminho | 00 | parâmetros | 04`.
//! Resposta: `01 | id:6 | caminho | 00 | corpo | 04`.

use camazotz_sim::{Plan, PlanReply as Reply, RecordedMessage, Recording, SessionState};
use camazotz_spec::{
    Confidence, DeviceRole, Direction, EchoRule, Endianness, Field, FieldRule, MessageRole, MessageType, Protocol,
    Selector, SelectorSource, SemanticClass, Spec, StringEncoding, Transport, TypeSelectors,
};

const PATH_COUNT: usize = 12;
const ID_FIELD: usize = 1;
const PATH_FIELD: usize = 2;

fn request(id: &str, path: &str, params: &str) -> Vec<u8> {
    [
        &[0x01][..],
        id.as_bytes(),
        path.as_bytes(),
        &[0],
        params.as_bytes(),
        &[0x04],
    ]
    .concat()
}

fn response(id: &str, path: &str, body: &str) -> Vec<u8> {
    [
        &[0x01][..],
        id.as_bytes(),
        path.as_bytes(),
        &[0],
        body.as_bytes(),
        &[0x04],
    ]
    .concat()
}

fn path(n: usize) -> String {
    format!("/items/{n}")
}

/// O corpo de um recurso muda com o caminho; `reading` é a leitura de tempo real dele.
fn body(path: &str, reading: usize) -> String {
    format!("{{\"of\":\"{path}\",\"reading\":{reading}}}")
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

fn delimited(mut field: Field, delimiter: u8) -> Field {
    field.delimiter = Some(delimiter);
    field
}

fn echo(name: &str, offset: usize, width: usize, request_field: usize) -> Field {
    field(
        name,
        offset,
        width,
        SemanticClass::Echo,
        Some(FieldRule::Echo(EchoRule { request_field })),
    )
}

/// Campos de referência medidos no caminho `/items/0` (8 bytes).
fn spec(with_selectors: bool) -> Spec {
    let mut spec = Spec::new(Protocol {
        name: "synthetic-selector".to_owned(),
        transport: Transport::Udp,
        device_role: DeviceRole::Server,
        port: None,
        decryption: None,
    });
    let start = field("start", 0, 1, SemanticClass::Constant { value: vec![0x01] }, None);
    let item_request = MessageType {
        id: "item-request".to_owned(),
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
            start.clone(),
            field("id", 1, 6, SemanticClass::Unknown, None),
            delimited(
                field(
                    "path",
                    7,
                    8,
                    SemanticClass::String {
                        encoding: StringEncoding::Ascii,
                    },
                    None,
                ),
                0,
            ),
            delimited(field("params", 16, 1, SemanticClass::Unknown, None), 0x04),
        ],
    };
    let item_response = MessageType {
        id: "item-response".to_owned(),
        opcode: None,
        direction: Direction::DeviceToClient,
        role: MessageRole::Response,
        responds_to: Some("item-request".to_owned()),
        responds_to_also: Vec::new(),
        answered_opcodes: Vec::new(),
        type_key: None,
        fidelity: None,
        segmentation: None,
        initiative: None,
        fields: vec![
            start,
            echo("id", 1, 6, ID_FIELD),
            delimited(echo("path", 7, 8, PATH_FIELD), 0),
            delimited(field("body", 16, 1, SemanticClass::Unknown, None), 0x04),
        ],
    };
    spec.messages = vec![item_request, item_response];
    if with_selectors {
        spec.selectors = vec![TypeSelectors {
            message: "item-request".to_owned(),
            selectors: vec![Selector {
                source: SelectorSource::Field { field: PATH_FIELD },
                echoed: true,
                distinct_values: PATH_COUNT,
                coverage: 1.0,
                confidence: Confidence::new(1.0).unwrap(),
                evidence: Vec::new(),
            }],
        }];
    }
    spec
}

fn message(direction: Direction, bytes: Vec<u8>) -> RecordedMessage {
    RecordedMessage { direction, bytes }
}

/// Um pedido e a resposta, um depois do outro, para cada caminho, na ordem `0..PATH_COUNT`.
fn recording_of(paths: &[(String, usize)]) -> Recording {
    let mut messages = Vec::new();
    for (at, (path, reading)) in paths.iter().enumerate() {
        let id = format!("{:06}", at + 1);
        messages.push(message(Direction::ClientToDevice, request(&id, path, "")));
        messages.push(message(
            Direction::DeviceToClient,
            response(&id, path, &body(path, *reading)),
        ));
    }
    Recording::new(messages).unwrap()
}

fn ordered_recording() -> Recording {
    let paths: Vec<(String, usize)> = (0..PATH_COUNT).map(|n| (path(n), 100)).collect();
    recording_of(&paths)
}

/// Pedidos de ids novos, fora da ordem da gravação.
fn shuffled() -> Vec<usize> {
    (0..PATH_COUNT).map(|n| n * 5 % PATH_COUNT).collect()
}

fn ask(plan: &Plan, state: &mut SessionState, id: &str, path: &str, params: &str) -> Reply {
    plan.respond(state, &request(id, path, params))
}

fn bytes(reply: &Reply) -> &[u8] {
    &reply.response.as_ref().expect("a response").bytes
}

#[test]
fn given_requests_in_shuffled_order_when_responding_then_each_gets_the_body_of_its_path() {
    let plan = Plan::build(spec(true), &ordered_recording()).unwrap();
    let mut state = plan.new_session();

    for (turn, n) in shuffled().into_iter().enumerate() {
        let id = format!("9{turn:05}");
        let reply = ask(&plan, &mut state, &id, &path(n), "");
        assert_eq!(bytes(&reply), response(&id, &path(n), &body(&path(n), 100)), "path {n}");
        assert_eq!(reply.response.unwrap().selection, Some("selector"));
    }
    assert_eq!(state.unknown_requests(), 0);
}

#[test]
fn given_a_new_parameter_when_responding_then_the_same_path_answers_by_the_nearest_exchange() {
    let plan = Plan::build(spec(true), &ordered_recording()).unwrap();
    let mut state = plan.new_session();

    let reply = ask(&plan, &mut state, "777777", &path(7), "flag 1700000000");

    let response = reply.response.expect("a response, not unknown_request");
    assert_eq!(response.bytes, self::response("777777", &path(7), &body(&path(7), 100)));
    assert_eq!(response.selection, Some("selector_nearest"));
    assert_eq!(state.unknown_requests(), 0);
}

#[test]
fn given_several_recordings_of_one_path_when_responding_repeatedly_then_they_take_turns() {
    let readings = [(path(3), 11), (path(3), 22), (path(3), 33), (path(4), 44)];
    let plan = Plan::build(spec(true), &recording_of(&readings)).unwrap();
    let mut state = plan.new_session();

    let seen: Vec<Vec<u8>> = (0..5)
        .map(|turn| bytes(&ask(&plan, &mut state, &format!("8{turn:05}"), &path(3), "")).to_vec())
        .collect();

    let expected: Vec<Vec<u8>> = [11, 22, 33, 11, 22]
        .iter()
        .enumerate()
        .map(|(turn, reading)| response(&format!("8{turn:05}"), &path(3), &body(&path(3), *reading)))
        .collect();
    assert_eq!(seen, expected);
}

#[test]
fn given_two_sessions_when_responding_then_each_starts_its_own_rotation() {
    let readings = [(path(3), 11), (path(3), 22)];
    let plan = Plan::build(spec(true), &recording_of(&readings)).unwrap();
    let (mut first, mut second) = (plan.new_session(), plan.new_session());

    ask(&plan, &mut first, "800001", &path(3), "");
    let again = ask(&plan, &mut second, "800002", &path(3), "");

    assert_eq!(bytes(&again), response("800002", &path(3), &body(&path(3), 11)));
}

#[test]
fn given_responses_recorded_out_of_order_when_pairing_then_the_transaction_id_pairs_them() {
    let (first, second, third) = ((path(1), 1), (path(2), 2), (path(3), 3));
    let ids = ["000001", "000002", "000003"];
    let mut messages = Vec::new();
    for (id, (path, _)) in ids.iter().zip([&first, &second, &third]) {
        messages.push(message(Direction::ClientToDevice, request(id, path, "")));
    }
    // As respostas voltam em outra ordem que os pedidos.
    for at in [2, 0, 1] {
        let (path, reading) = [&first, &second, &third][at];
        messages.push(message(
            Direction::DeviceToClient,
            response(ids[at], path, &body(path, *reading)),
        ));
    }
    let plan = Plan::build(spec(false), &Recording::new(messages).unwrap()).unwrap();
    let mut state = plan.new_session();

    for (at, (path, reading)) in [first, second, third].iter().enumerate() {
        let reply = plan.respond(&mut state, &request(ids[at], path, ""));
        assert_eq!(bytes(&reply), response(ids[at], path, &body(path, *reading)), "{path}");
    }
}

#[test]
fn given_a_response_with_an_unknown_transaction_id_when_pairing_then_it_pairs_by_order() {
    let paths = [(path(1), 1), (path(2), 2), (path(3), 3)];
    let ids = ["000001", "000002", "000003"];
    let mut messages: Vec<RecordedMessage> = ids
        .iter()
        .zip(&paths)
        .map(|(id, (path, _))| message(Direction::ClientToDevice, request(id, path, "")))
        .collect();
    // A segunda resposta ecoa um id que nenhum pedido tem.
    for (at, id) in ["000001", "999999", "000003"].iter().enumerate() {
        let (path, reading) = &paths[at];
        messages.push(message(
            Direction::DeviceToClient,
            response(id, path, &body(path, *reading)),
        ));
    }
    let plan = Plan::build(spec(false), &Recording::new(messages).unwrap()).unwrap();
    let mut state = plan.new_session();

    let (path, reading) = &paths[1];
    let reply = plan.respond(&mut state, &request(ids[1], path, ""));
    // O id gravado (desconhecido) não importa aqui: o que prova o pareamento é o corpo do caminho pedido.
    let recorded = response("999999", path, &body(path, *reading));
    assert_eq!(bytes(&reply), recorded);
}

#[test]
fn given_a_spec_without_selectors_when_responding_then_the_choice_does_not_use_them() {
    let plan = Plan::build(spec(false), &ordered_recording()).unwrap();
    let mut state = plan.new_session();

    let reply = ask(&plan, &mut state, "900001", &path(5), "");

    assert_eq!(reply.response.expect("a response").selection, None);
}

#[test]
fn given_a_spec_without_selectors_when_it_is_serialized_then_no_selectors_key_appears() {
    let json = spec(false).to_json().unwrap();

    assert!(!json.contains("selectors"), "{json}");
}
