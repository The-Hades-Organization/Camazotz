//! Protocolo de texto por linha em que o cliente manda um espaço solto depois do fim de linha: na gravação enquadrada
//! o espaço abre a mensagem seguinte (`" {...}\r\n"`), mas num fluxo vivo ele chega separado, junto do fim da
//! mensagem anterior ou antes de a primeira existir. O simulador alinha o pedido recebido ao formato gravado.

use camazotz_sim::{Frame, Plan, RecordedMessage, Recording};
use camazotz_spec::{
    Confidence, DeviceRole, Direction, Endianness, Field, MessageRole, MessageType, Protocol, SemanticClass, Spec,
    Transport,
};

const PAD: u8 = b' ';
const GET_A: &[u8] = b"{\"m\":\"a\"}\r\n";
const GET_B: &[u8] = b"{\"m\":\"b\"}\r\n";
const ANSWER_A: &[u8] = b"{\"r\":\"A\"}\r\n";
const ANSWER_B: &[u8] = b"{\"r\":\"B\"}\r\n";

fn constant(name: &str, offset: usize, bytes: &[u8]) -> Field {
    Field {
        name: name.to_owned(),
        offset,
        width: bytes.len(),
        endianness: Endianness::Big,
        semantics: SemanticClass::Constant { value: bytes.to_vec() },
        confidence: Confidence::new(1.0).unwrap(),
        evidence: Vec::new(),
        rule: None,
        delimiter: None,
        width_from: None,
    }
}

fn message(id: &str, direction: Direction, role: MessageRole, fields: Vec<Field>) -> MessageType {
    MessageType {
        id: id.to_owned(),
        opcode: None,
        direction,
        role,
        responds_to: None,
        responds_to_also: Vec::new(),
        answered_opcodes: Vec::new(),
        type_key: None,
        fidelity: None,
        initiative: None,
        segmentation: None,
        fields,
    }
}

fn request_type(id: &str, body: &[u8]) -> MessageType {
    let fields = vec![constant("pad", 0, &[PAD]), constant("body", 1, body)];
    message(id, Direction::ClientToDevice, MessageRole::Request, fields)
}

fn response_type(id: &str, answers: &str, body: &[u8]) -> MessageType {
    let mut response = message(
        id,
        Direction::DeviceToClient,
        MessageRole::Response,
        vec![constant("body", 0, body)],
    );
    response.responds_to = Some(answers.to_owned());
    response
}

fn padded(line: &[u8]) -> Vec<u8> {
    [&[PAD][..], line].concat()
}

fn plan() -> Plan {
    let mut spec = Spec::new(Protocol {
        name: "padded-lines".to_owned(),
        transport: Transport::Tcp,
        device_role: DeviceRole::Server,
        port: None,
        decryption: None,
    });
    spec.messages = vec![
        request_type("get-a", GET_A),
        response_type("answer-a", "get-a", ANSWER_A),
        request_type("get-b", GET_B),
        response_type("answer-b", "get-b", ANSWER_B),
    ];
    let line = |direction, bytes: Vec<u8>| RecordedMessage { direction, bytes };
    let recording = Recording::new(vec![
        line(Direction::ClientToDevice, padded(GET_A)),
        line(Direction::DeviceToClient, ANSWER_A.to_vec()),
        line(Direction::ClientToDevice, padded(GET_B)),
        line(Direction::DeviceToClient, ANSWER_B.to_vec()),
        line(Direction::ClientToDevice, padded(GET_A)),
        line(Direction::DeviceToClient, ANSWER_A.to_vec()),
    ])
    .unwrap();
    Plan::build(spec, &recording).unwrap()
}

fn answer(plan: &Plan, request: &[u8]) -> Option<Vec<u8>> {
    let mut session = plan.new_session();
    plan.respond(&mut session, request)
        .response
        .map(|response| response.bytes)
}

#[test]
fn given_the_recorded_form_when_responding_then_the_recorded_answer_comes_back() {
    assert_eq!(answer(&plan(), &padded(GET_A)).as_deref(), Some(ANSWER_A));
}

#[test]
fn given_a_request_without_the_leading_space_when_responding_then_it_is_answered() {
    let plan = plan();
    assert_eq!(answer(&plan, GET_B).as_deref(), Some(ANSWER_B));
}

#[test]
fn given_a_request_with_the_space_of_the_next_one_when_responding_then_it_is_answered() {
    let plan = plan();
    assert_eq!(answer(&plan, &[GET_A, &[PAD][..]].concat()).as_deref(), Some(ANSWER_A));
}

#[test]
fn given_a_request_with_a_different_body_when_aligning_then_it_stays_unanswered() {
    let plan = plan();
    assert_eq!(answer(&plan, b"{\"m\":\"zzz\"}\r\n"), None);
}

#[test]
fn given_only_the_padding_byte_when_responding_then_nothing_is_answered_nor_counted_as_unknown() {
    let plan = plan();
    let mut session = plan.new_session();
    let reply = plan.respond(&mut session, &[PAD]);
    assert!(reply.response.is_none());
    assert_eq!(session.unknown_requests(), 0);
}

#[test]
fn given_a_stream_when_framing_then_the_space_that_follows_the_line_stays_for_the_next_message() {
    let plan = plan();
    let stream = [GET_A, &[PAD][..]].concat();
    assert_eq!(plan.next_frame(&stream), Frame::Complete(GET_A.len()));
    assert_eq!(plan.next_frame(&[PAD]), Frame::Incomplete);
    assert_eq!(plan.next_frame(&padded(GET_B)), Frame::Complete(GET_B.len() + 1));
}
