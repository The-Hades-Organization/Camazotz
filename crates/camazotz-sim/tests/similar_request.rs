//! Pedido de texto que só difere do gravado em valores que mudam sozinhos (nonce, resumo) e que a especificação não
//! marcou como dinâmicos: o simulador responde com a troca de conteúdo mais parecido em vez de calar.

use camazotz_sim::{Plan, RecordedMessage, Recording};
use camazotz_spec::{
    Confidence, DeviceRole, Direction, Endianness, Field, MessageRole, MessageType, Protocol, SemanticClass, Spec,
    Transport,
};

const HEAD: &[u8] = b"GET /";
const TAIL: &[u8] = b" HTTP/1.1\r\nHost: dev\r\nUser: admin\r\nN=";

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

fn request(path: &str, nonce: &str) -> Vec<u8> {
    [HEAD, path.as_bytes(), TAIL, nonce.as_bytes()].concat()
}

fn plan() -> Plan {
    let mut spec = Spec::new(Protocol {
        name: "similar".to_owned(),
        transport: Transport::Tcp,
        device_role: DeviceRole::Server,
        port: None,
        decryption: None,
    });
    let tail_at = HEAD.len() + 5;
    let request_type = message(
        "get",
        Direction::ClientToDevice,
        MessageRole::Request,
        vec![
            constant("head", 0, HEAD),
            field("path", HEAD.len(), 5, SemanticClass::Unknown),
            constant("tail", tail_at, TAIL),
            field("nonce", tail_at + TAIL.len(), 8, SemanticClass::Unknown),
        ],
    );
    let mut response_type = message(
        "answer",
        Direction::DeviceToClient,
        MessageRole::Response,
        vec![
            constant("prefix", 0, b"answer-"),
            field("which", 7, 5, SemanticClass::Unknown),
        ],
    );
    response_type.responds_to = Some("get".to_owned());
    spec.messages = vec![request_type, response_type];
    let line = |direction, bytes: Vec<u8>| RecordedMessage { direction, bytes };
    let recording = Recording::new(vec![
        line(Direction::ClientToDevice, request("alpha", "aaaaaaaa")),
        line(Direction::DeviceToClient, b"answer-alpha".to_vec()),
        line(Direction::ClientToDevice, request("gamma", "bbbbbbbb")),
        line(Direction::DeviceToClient, b"answer-gamma".to_vec()),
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
fn given_an_unseen_nonce_when_responding_then_the_closest_recorded_request_answers() {
    let plan = plan();
    assert_eq!(
        answer(&plan, &request("gamma", "cccccccc")).as_deref(),
        Some(&b"answer-gamma"[..])
    );
    assert_eq!(
        answer(&plan, &request("alpha", "dddddddd")).as_deref(),
        Some(&b"answer-alpha"[..])
    );
}

#[test]
fn given_a_request_that_shares_too_little_when_responding_then_nothing_is_invented() {
    let plan = plan();
    let stranger = [HEAD, b"zzzzz", b" HTTP/9.9\r\nAgent: other\r\nQ=", b"qqqqqqqq"].concat();
    assert_eq!(answer(&plan, &stranger), None);
}

#[test]
fn given_a_binary_request_that_shares_most_tokens_when_responding_then_nothing_is_invented() {
    // Tipo binário (byte de controle no início e no fim): a parecença por tokens de texto não vale, e o pedido que
    // nenhuma troca casa fica sem resposta.
    let mut spec = Spec::new(Protocol {
        name: "binary".to_owned(),
        transport: Transport::Tcp,
        device_role: DeviceRole::Server,
        port: None,
        decryption: None,
    });
    let mut response_type = message(
        "answer",
        Direction::DeviceToClient,
        MessageRole::Response,
        vec![constant("prefix", 0, b"ok")],
    );
    response_type.responds_to = Some("get".to_owned());
    spec.messages = vec![
        message(
            "get",
            Direction::ClientToDevice,
            MessageRole::Request,
            vec![
                constant("head", 0, b"\x01a b c d "),
                field("tail", 8, 1, SemanticClass::Unknown),
            ],
        ),
        response_type,
    ];
    let line = |direction, bytes: &[u8]| RecordedMessage {
        direction,
        bytes: bytes.to_vec(),
    };
    let recording = Recording::new(vec![
        line(Direction::ClientToDevice, b"\x01a b c d \x10"),
        line(Direction::DeviceToClient, b"ok"),
    ])
    .unwrap();
    let plan = Plan::build(spec, &recording).unwrap();
    assert_eq!(answer(&plan, b"\x01a b c d \x10").as_deref(), Some(&b"ok"[..]));
    assert_eq!(answer(&plan, b"\x01a b c d \x20"), None);
    // Com casamento frouxo, o tipo reconhecido responde com a troca dele, e o log diz por quê.
    let loose = plan.with_loose_match(true);
    let mut session = loose.new_session();
    let response = loose.respond(&mut session, b"\x01a b c d \x20").response.unwrap();
    assert_eq!(response.bytes, b"ok");
    assert_eq!(response.selection, Some("loose"));
    // Um pedido que não é do tipo continua sem resposta.
    assert_eq!(answer(&loose, b"\x02zzz"), None);
}
