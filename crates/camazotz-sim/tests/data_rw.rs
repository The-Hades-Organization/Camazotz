//! Dados com estado (N3): a leitura devolve o que a escrita aceita guardou, e o arquivo do estado é editável.
//!
//! Binário: escrita `W | reg | valor:2` -> `A`; leitura `R | reg` -> `V | valor:2`.
//! JSON: escrita `S | corpo` -> `K`; leitura `G` -> `R | tamanho:3 | corpo | 04`.

use std::path::PathBuf;
use std::sync::Arc;

use camazotz_sim::{DeviceStore, Plan, RecordedMessage, Recording, SessionState, show_store};
use camazotz_spec::{
    AccessKind, BodySchema, Confidence, DataAccess, DataLink, DataModel, DataRef, DataTarget, DeviceRole, Direction,
    Endianness, FidelityLevel, Field, JsonClass, JsonField, JsonType, MessageBody, MessageRole, MessageType, Protocol,
    SemanticClass, Spec, Transport,
};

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

fn constant(name: &str, bytes: &[u8]) -> Field {
    field(name, 0, bytes.len(), SemanticClass::Constant { value: bytes.to_vec() })
}

fn message(id: &str, role: MessageRole, responds_to: Option<&str>, fields: Vec<Field>) -> MessageType {
    MessageType {
        id: id.to_owned(),
        opcode: None,
        direction: match role {
            MessageRole::Request => Direction::ClientToDevice,
            _ => Direction::DeviceToClient,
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

fn spec_with(messages: Vec<MessageType>, links: Vec<(DataRef, DataRef)>) -> Spec {
    let mut spec = Spec::new(Protocol {
        name: "target-01".to_owned(),
        transport: Transport::Tcp,
        device_role: DeviceRole::Server,
        port: None,
        decryption: None,
    });
    spec.messages = messages;
    spec.data = Some(DataModel {
        access: vec![DataAccess {
            message: "set".to_owned(),
            kind: AccessKind::Write,
            confidence: Confidence::new(1.0).unwrap(),
            evidence: Vec::new(),
        }],
        links: links
            .into_iter()
            .map(|(write, read)| DataLink {
                write,
                read,
                confidence: Confidence::new(1.0).unwrap(),
                evidence: Vec::new(),
            })
            .collect(),
    });
    spec
}

fn recording(pairs: &[(&[u8], &[u8])]) -> Recording {
    Recording::new(
        pairs
            .iter()
            .flat_map(|(request, response)| {
                [
                    RecordedMessage {
                        direction: Direction::ClientToDevice,
                        bytes: request.to_vec(),
                    },
                    RecordedMessage {
                        direction: Direction::DeviceToClient,
                        bytes: response.to_vec(),
                    },
                ]
            })
            .collect(),
    )
    .unwrap()
}

fn data_ref(message: &str, target: DataTarget) -> DataRef {
    DataRef {
        message: message.to_owned(),
        target,
    }
}

fn ask(plan: &Plan, state: &mut SessionState, request: &[u8]) -> Vec<u8> {
    plan.respond(state, request).response.expect("resposta").bytes
}

fn state_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("camazotz-data-rw-{name}-{}", std::process::id()));
    std::fs::remove_dir_all(&dir).ok(); // sobra de execução anterior; ausente é o caso comum
    dir
}

// ---------- binário ----------

const WRITE_RECORDED: &[u8] = b"W\x01\x00\x10";
const READ: &[u8] = b"R\x01";
const VALUE_RECORDED: &[u8] = b"V\x00\x10";

fn binary_spec() -> Spec {
    spec_with(
        vec![
            message(
                "set",
                MessageRole::Request,
                None,
                vec![
                    constant("op", b"W"),
                    field("reg", 1, 1, SemanticClass::Unknown),
                    field("value", 2, 2, SemanticClass::Unknown),
                ],
            ),
            message("ack", MessageRole::Response, Some("set"), vec![constant("ack", b"A")]),
            message(
                "get",
                MessageRole::Request,
                None,
                vec![constant("op", b"R"), field("reg", 1, 1, SemanticClass::Unknown)],
            ),
            message(
                "val",
                MessageRole::Response,
                Some("get"),
                vec![constant("op", b"V"), field("value", 1, 2, SemanticClass::Unknown)],
            ),
        ],
        vec![(
            data_ref("set", DataTarget::Field { index: 2 }),
            data_ref("val", DataTarget::Field { index: 1 }),
        )],
    )
}

fn binary_plan() -> Plan {
    Plan::build(
        binary_spec(),
        &recording(&[(WRITE_RECORDED, b"A"), (READ, VALUE_RECORDED)]),
    )
    .unwrap()
}

#[test]
fn given_a_register_write_when_reading_afterwards_then_the_new_value_comes_back() {
    let plan = binary_plan();
    let mut state = plan.new_session();
    assert_eq!(ask(&plan, &mut state, b"W\x01\x00\x42"), b"A");
    let response = plan.respond(&mut state, READ).response.unwrap();
    assert_eq!(response.bytes, b"V\x00\x42");
    assert_eq!(response.fidelity.level, FidelityLevel::StatefulData);
}

#[test]
fn given_no_write_when_reading_then_the_recorded_value_comes_back() {
    let plan = binary_plan();
    let mut state = plan.new_session();
    assert_eq!(ask(&plan, &mut state, READ), VALUE_RECORDED);
}

#[test]
fn given_a_consistent_recording_when_the_plan_loads_then_it_reproduces_it() {
    assert!(binary_plan().unreproduced_types().is_empty());
}

#[test]
fn given_a_link_the_recording_contradicts_when_the_plan_loads_then_the_read_falls_back_to_replay() {
    // A leitura gravada depois da escrita não mostra o valor escrito: a ligação é espúria.
    let plan = Plan::build(
        binary_spec(),
        &recording(&[(WRITE_RECORDED, b"A"), (READ, b"V\x00\x99")]),
    )
    .unwrap();
    assert_eq!(plan.unreproduced_types(), vec!["val"]);
    let mut state = plan.new_session();
    ask(&plan, &mut state, b"W\x01\x00\x42");
    assert_eq!(ask(&plan, &mut state, READ), b"V\x00\x99");
}

#[test]
fn given_a_state_file_edited_by_hand_when_reading_then_the_edited_value_comes_back() {
    let dir = state_dir("edit");
    let store = DeviceStore::in_dir(&dir, "device").unwrap();
    let plan = binary_plan().with_store(Arc::new(store)).unwrap();
    let mut state = plan.new_session();
    assert_eq!(ask(&plan, &mut state, READ), VALUE_RECORDED);

    std::fs::write(dir.join("device.json"), r#"{"values":{"val field 1":7}}"#).unwrap();
    assert_eq!(ask(&plan, &mut state, READ), b"V\x00\x07");
    std::fs::remove_dir_all(&dir).ok(); // limpeza do teste; falha aqui não muda o resultado
}

#[test]
fn given_a_write_when_a_new_run_opens_the_same_state_dir_then_the_value_persists() {
    let dir = state_dir("persist");
    let first = binary_plan()
        .with_store(Arc::new(DeviceStore::in_dir(&dir, "device").unwrap()))
        .unwrap();
    let mut state = first.new_session();
    ask(&first, &mut state, b"W\x01\x00\x42");

    let second = binary_plan()
        .with_store(Arc::new(DeviceStore::in_dir(&dir, "device").unwrap()))
        .unwrap();
    let mut state = second.new_session();
    assert_eq!(ask(&second, &mut state, READ), b"V\x00\x42");
    assert_eq!(show_store(&dir, "device").unwrap()["val field 1"], 0x42);
    std::fs::remove_dir_all(&dir).ok(); // limpeza do teste; falha aqui não muda o resultado
}

#[test]
fn given_a_corrupt_state_file_when_reading_then_the_recorded_value_comes_back_with_a_reason() {
    let dir = state_dir("corrupt");
    let plan = binary_plan()
        .with_store(Arc::new(DeviceStore::in_dir(&dir, "device").unwrap()))
        .unwrap();
    std::fs::write(dir.join("device.json"), "not json").unwrap();
    let mut state = plan.new_session();
    let response = plan.respond(&mut state, READ).response.unwrap();
    assert_eq!(response.bytes, VALUE_RECORDED);
    assert!(
        response
            .rewrite_reason
            .is_some_and(|reason| reason.contains("state store"))
    );
    std::fs::remove_dir_all(&dir).ok(); // limpeza do teste; falha aqui não muda o resultado
}

// ---------- JSON ----------

fn json_body(setpoint: u32) -> String {
    format!(r#"{{"setpoint":{setpoint}}}"#)
}

fn json_read(setpoint: u32) -> Vec<u8> {
    let body = json_body(setpoint);
    let mut bytes = format!("R{:03}{body}", body.len()).into_bytes();
    bytes.push(0x04);
    bytes
}

fn json_write(setpoint: u32) -> Vec<u8> {
    format!("S{}", json_body(setpoint)).into_bytes()
}

fn json_spec() -> Spec {
    let recorded = json_body(21);
    let mut spec = spec_with(
        vec![
            message(
                "set",
                MessageRole::Request,
                None,
                vec![
                    constant("op", b"S"),
                    field("body", 1, recorded.len(), SemanticClass::Unknown),
                ],
            ),
            message("ack", MessageRole::Response, Some("set"), vec![constant("ack", b"K")]),
            message("get", MessageRole::Request, None, vec![constant("op", b"G")]),
            message(
                "val",
                MessageRole::Response,
                Some("get"),
                vec![
                    constant("op", b"R"),
                    field("size", 1, 3, SemanticClass::Size),
                    field("body", 4, recorded.len(), SemanticClass::Unknown),
                    field(
                        "end",
                        4 + recorded.len(),
                        1,
                        SemanticClass::Constant { value: vec![0x04] },
                    ),
                ],
            ),
        ],
        vec![(
            data_ref(
                "set",
                DataTarget::Json {
                    path: "$.setpoint".to_owned(),
                },
            ),
            data_ref(
                "val",
                DataTarget::Json {
                    path: "$.setpoint".to_owned(),
                },
            ),
        )],
    );
    let schema = || BodySchema::Json {
        fields: vec![JsonField {
            path: "$.setpoint".to_owned(),
            json_type: JsonType::Integer,
            optional: false,
            range: None,
            length: None,
            semantics: JsonClass::Unknown,
            confidence: Confidence::new(1.0).unwrap(),
            evidence: Vec::new(),
        }],
    };
    spec.bodies = vec![
        MessageBody {
            message: "set".to_owned(),
            field: 1,
            schema: schema(),
        },
        MessageBody {
            message: "val".to_owned(),
            field: 2,
            schema: schema(),
        },
    ];
    spec
}

fn json_plan() -> Plan {
    Plan::build(
        json_spec(),
        &recording(&[(&json_write(21), b"K"), (b"G", &json_read(21))]),
    )
    .unwrap()
}

#[test]
fn given_a_setpoint_write_when_reading_afterwards_then_the_json_body_shows_the_new_value() {
    let plan = json_plan();
    assert!(plan.unreproduced_types().is_empty(), "{:?}", plan.unreproduced_types());
    let mut state = plan.new_session();
    assert_eq!(ask(&plan, &mut state, &json_write(30)), b"K");
    assert_eq!(ask(&plan, &mut state, b"G"), json_read(30));
}

#[test]
fn given_a_state_value_of_another_width_when_reading_then_the_body_size_follows() {
    let dir = state_dir("json-width");
    let plan = json_plan()
        .with_store(Arc::new(DeviceStore::in_dir(&dir, "device").unwrap()))
        .unwrap();
    std::fs::write(dir.join("device.json"), r#"{"values":{"val $.setpoint":5}}"#).unwrap();
    let mut state = plan.new_session();
    assert_eq!(ask(&plan, &mut state, b"G"), json_read(5));
    std::fs::remove_dir_all(&dir).ok(); // limpeza do teste; falha aqui não muda o resultado
}
