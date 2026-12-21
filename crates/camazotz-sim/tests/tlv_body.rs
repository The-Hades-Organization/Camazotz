//! Estrutura TLV com eco de id de largura variável e contador: o simulador reescreve só as folhas dinâmicas e o
//! comprimento dos blocos acompanha (forma curta e longa).
//!
//! Pedido: `Q | 30 len (02 len id)`. Resposta: `R | 30 len (02 len id) (04 len texto) (06 len contador)`.

use camazotz_sim::{Plan, RecordedMessage, Recording};
use camazotz_spec::{
    Confidence, DeviceRole, Direction, Endianness, Field, LengthForm, MessageRole, MessageType, NodeClass, Protocol,
    SemanticClass, Spec, Structure, StructureNode, StructureShape, TagForm, Transport,
};

fn length(size: usize) -> Vec<u8> {
    if size < 0x80 {
        vec![u8::try_from(size).unwrap()]
    } else if size < 0x100 {
        vec![0x81, u8::try_from(size).unwrap()]
    } else {
        vec![
            0x82,
            u8::try_from(size >> 8).unwrap(),
            u8::try_from(size & 0xff).unwrap(),
        ]
    }
}

fn block(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend(length(value.len()));
    out.extend_from_slice(value);
    out
}

fn request(id: &[u8]) -> Vec<u8> {
    let mut out = vec![b'Q'];
    out.extend(block(0x30, &block(0x02, id)));
    out
}

fn response(id: &[u8], counter: u8) -> Vec<u8> {
    let mut inner = block(0x02, id);
    inner.extend(block(0x04, b"ok"));
    inner.extend(block(0x06, &[counter]));
    let mut out = vec![b'R'];
    out.extend(block(0x30, &inner));
    out
}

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

fn message(id: &str, direction: Direction, role: MessageRole, start: u8, body: usize) -> MessageType {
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
        initiative: None,
        segmentation: None,
        fields: vec![
            field("start", 0, 1, SemanticClass::Constant { value: vec![start] }),
            field("body", 1, body, SemanticClass::Unknown),
        ],
    }
}

fn node(path: &str, constructed: bool, class: Option<NodeClass>) -> StructureNode {
    StructureNode {
        path: path.to_owned(),
        constructed,
        occurs: None,
        class,
        length_range: None,
        confidence: None,
        evidence: Vec::new(),
    }
}

fn structure(message: &str, nodes: Vec<StructureNode>) -> Structure {
    Structure {
        message: message.to_owned(),
        field: 1,
        shape: StructureShape::Tlv {
            tag: TagForm::Fixed {
                width: 1,
                endianness: None,
            },
            length: LengthForm::ShortLong,
            max_depth: 2,
            nodes,
        },
    }
}

fn spec() -> Spec {
    let mut spec = Spec::new(Protocol {
        name: "target-01".to_owned(),
        transport: Transport::Udp,
        device_role: DeviceRole::Server,
        port: None,
        decryption: None,
    });
    spec.messages = vec![
        message(
            "ask",
            Direction::ClientToDevice,
            MessageRole::Request,
            b'Q',
            request(&[7]).len() - 1,
        ),
        message(
            "answer",
            Direction::DeviceToClient,
            MessageRole::Response,
            b'R',
            response(&[7], 5).len() - 1,
        ),
    ];
    spec.structures = vec![
        structure(
            "ask",
            vec![
                node("/30", true, None),
                node("/30/02", false, Some(NodeClass::Volatile)),
            ],
        ),
        structure(
            "answer",
            vec![
                node("/30", true, None),
                node(
                    "/30/02",
                    false,
                    Some(NodeClass::Echo {
                        request_path: Some("/30/02".to_owned()),
                        request_field: None,
                    }),
                ),
                node("/30/04", false, Some(NodeClass::Constant { value: b"ok".to_vec() })),
                node("/30/06", false, Some(NodeClass::Counter)),
            ],
        ),
    ];
    spec.validate().expect("spec válida");
    spec
}

fn plan() -> Plan {
    let recording = Recording::new(vec![
        RecordedMessage {
            direction: Direction::ClientToDevice,
            bytes: request(&[7]),
        },
        RecordedMessage {
            direction: Direction::DeviceToClient,
            bytes: response(&[7], 5),
        },
    ])
    .unwrap();
    Plan::build(spec(), &recording).unwrap()
}

fn answer(plan: &Plan, state: &mut camazotz_sim::SessionState, asked: &[u8]) -> Vec<u8> {
    plan.respond(state, asked).response.expect("resposta").bytes
}

#[test]
fn given_a_tlv_structure_when_the_plan_loads_then_it_reproduces_the_recording() {
    let plan = plan();
    assert!(plan.unreproduced_types().is_empty(), "{:?}", plan.unreproduced_types());
}

#[test]
fn given_the_recorded_request_when_responding_then_the_response_is_the_recorded_one() {
    let plan = plan();
    let mut state = plan.new_session();
    assert_eq!(answer(&plan, &mut state, &request(&[7])), response(&[7], 5));
}

#[test]
fn given_an_id_of_a_new_width_when_responding_then_the_echo_and_every_enclosing_length_follow() {
    let plan = plan();
    for id in [vec![1, 2, 3], vec![9; 130], vec![4; 300]] {
        let mut state = plan.new_session();
        let bytes = answer(&plan, &mut state, &request(&id));
        assert_eq!(bytes, response(&id, 5), "id de {} bytes", id.len());
    }
}

#[test]
fn given_two_requests_when_responding_then_the_counter_leaf_advances() {
    let plan = plan();
    let mut state = plan.new_session();
    let first = answer(&plan, &mut state, &request(&[7]));
    let second = answer(&plan, &mut state, &request(&[7]));
    assert_eq!(first, response(&[7], 5));
    assert_eq!(second, response(&[7], 6));
}

#[test]
fn given_requests_that_alternate_after_the_first_search_when_responding_then_each_keeps_its_own_echo() {
    let plan = plan();
    for round in 0..3 {
        for id in [vec![1, 2, 3], vec![9; 130]] {
            let mut state = plan.new_session();
            let bytes = answer(&plan, &mut state, &request(&id));
            assert_eq!(bytes, response(&id, 5), "volta {round}, id de {} bytes", id.len());
        }
    }
}
