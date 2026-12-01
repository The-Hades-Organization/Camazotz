//! Pedido de escrita visto uma vez por caminho, com um epoch no corpo que muda a cada chamada: nenhum valor se repete
//! (não há seletor) e o conteúdo nunca é igual, mas a resposta sai da troca do mesmo caminho em vez de cair em replay.
//!
//! Pedido: `01 | id:6 | caminho | 00 | corpo | 04`. Resposta: `01 | id:6 | caminho | 00 | corpo | 04`.

use camazotz_sim::{Plan, RecordedMessage, Recording};
use camazotz_spec::{
    BodySchema, Confidence, DeviceRole, Direction, EchoRule, Endianness, Field, FieldRule, JsonClass, JsonField,
    JsonTimestampFormat, JsonType, MessageBody, MessageRole, MessageType, Protocol, SemanticClass, Spec,
    StringEncoding, Transport,
};

const ID_FIELD: usize = 1;
const PATH_FIELD: usize = 2;
const BODY_FIELD: usize = 3;
const PATH_COUNT: usize = 5;
const RECORDED_EPOCH: u64 = 1_700_000_000;
/// O caminho cuja gravação é a mensagem de erro do dispositivo.
const FAILING_PATH: usize = 2;

fn path(n: usize) -> String {
    format!("/clock/{n}")
}

fn epoch_body(epoch: u64) -> String {
    format!("{{\"epoch\":{epoch}}}")
}

/// A resposta gravada de cada caminho; uma delas é erro do dispositivo e tem de se repetir como está.
fn reply_body(n: usize) -> String {
    if n == FAILING_PATH {
        "{\"status\":\"error\",\"code\":13}".to_owned()
    } else {
        format!("{{\"status\":\"ok\",\"of\":{n}}}")
    }
}

fn frame(id: &str, path: &str, body: &str) -> Vec<u8> {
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

fn text() -> SemanticClass {
    SemanticClass::String {
        encoding: StringEncoding::Ascii,
    }
}

/// Sem `selectors`: nenhum valor se repete, então o detector não registraria seletor para o tipo.
fn spec() -> Spec {
    let mut spec = Spec::new(Protocol {
        name: "synthetic-unique-write".to_owned(),
        transport: Transport::Udp,
        device_role: DeviceRole::Server,
        port: None,
        decryption: None,
    });
    let start = field("start", 0, 1, SemanticClass::Constant { value: vec![0x01] }, None);
    let write_request = MessageType {
        id: "write-request".to_owned(),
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
            delimited(field("path", 7, 8, text(), None), 0),
            delimited(field("body", 16, 1, SemanticClass::Unknown, None), 0x04),
        ],
    };
    let write_response = MessageType {
        id: "write-response".to_owned(),
        opcode: None,
        direction: Direction::DeviceToClient,
        role: MessageRole::Response,
        responds_to: Some("write-request".to_owned()),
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
    spec.messages = vec![write_request, write_response];
    // O corpo do pedido carrega o epoch, que muda a cada chamada.
    spec.bodies = vec![MessageBody {
        message: "write-request".to_owned(),
        field: BODY_FIELD,
        schema: BodySchema::Json {
            fields: vec![JsonField {
                path: "$.epoch".to_owned(),
                json_type: JsonType::Integer,
                optional: false,
                range: None,
                length: None,
                semantics: JsonClass::Timestamp {
                    format: JsonTimestampFormat::EpochSeconds,
                },
                confidence: Confidence::new(1.0).unwrap(),
                evidence: Vec::new(),
            }],
        },
    }];
    spec
}

fn message(direction: Direction, bytes: Vec<u8>) -> RecordedMessage {
    RecordedMessage { direction, bytes }
}

fn recording() -> Recording {
    let mut messages = Vec::new();
    for n in 0..PATH_COUNT {
        let id = format!("{:06}", n + 1);
        let body = epoch_body(RECORDED_EPOCH + n as u64);
        messages.push(message(Direction::ClientToDevice, frame(&id, &path(n), &body)));
        messages.push(message(Direction::DeviceToClient, frame(&id, &path(n), &reply_body(n))));
    }
    Recording::new(messages).unwrap()
}

#[test]
fn given_a_write_seen_once_per_path_when_the_epoch_changes_then_the_recorded_response_of_the_path_answers() {
    let plan = Plan::build(spec(), &recording()).unwrap();
    let mut state = plan.new_session();

    for n in (0..PATH_COUNT).rev() {
        let id = format!("9{n:05}");
        let body = epoch_body(RECORDED_EPOCH + 5_000_000 + n as u64);
        let reply = plan.respond(&mut state, &frame(&id, &path(n), &body));

        let response = reply
            .response
            .unwrap_or_else(|| panic!("a response for path {n}, not unknown_request"));
        assert_eq!(response.bytes, frame(&id, &path(n), &reply_body(n)), "path {n}");
        assert_eq!(response.selection, Some("nearest"), "path {n}");
    }
    assert_eq!(state.unknown_requests(), 0);
}

#[test]
fn given_a_recorded_request_when_it_is_repeated_exactly_then_the_content_decides_and_not_the_fallback() {
    let plan = Plan::build(spec(), &recording()).unwrap();
    let mut state = plan.new_session();

    let reply = plan.respond(&mut state, &frame("000001", &path(0), &epoch_body(RECORDED_EPOCH)));

    assert_eq!(reply.response.expect("a response").selection, None);
}
