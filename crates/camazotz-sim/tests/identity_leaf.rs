//! A identidade fictícia troca o serial gravado numa folha TLV marcada.

use camazotz_sim::{Identity, Plan, RecordedMessage, Recording};
use camazotz_spec::{
    Confidence, DeviceRole, Direction, Endianness, Field, LengthForm, MessageRole, MessageType, NodeClass, Protocol,
    SemanticClass, SensitiveKind, SensitiveMark, Spec, Structure, StructureNode, StructureShape, TagForm, Transport,
};

const SERIAL: &[u8] = b"ORIG0001";
/// `30 0a | 02 08 serial`: um bloco com uma folha.
const BODY: &[u8] = b"\x30\x0a\x02\x08ORIG0001";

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

fn message(id: &str, direction: Direction, role: MessageRole, start: u8, fields: Vec<Field>) -> MessageType {
    let mut all = vec![field("start", 0, 1, SemanticClass::Constant { value: vec![start] })];
    all.extend(fields);
    MessageType {
        id: id.to_owned(),
        opcode: None,
        type_key: None,
        direction,
        role,
        responds_to: (role == MessageRole::Response).then(|| "ask".to_owned()),
        responds_to_also: Vec::new(),
        answered_opcodes: Vec::new(),
        fidelity: None,
        segmentation: None,
        initiative: None,
        fields: all,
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

fn spec() -> Spec {
    let mut spec = Spec::new(Protocol {
        name: "target-01".to_owned(),
        transport: Transport::Tcp,
        device_role: DeviceRole::Server,
        port: None,
        decryption: None,
    });
    let body = field("body", 1, BODY.len(), SemanticClass::Constant { value: BODY.to_vec() });
    spec.messages = vec![
        message("ask", Direction::ClientToDevice, MessageRole::Request, b'Q', Vec::new()),
        message(
            "answer",
            Direction::DeviceToClient,
            MessageRole::Response,
            b'R',
            vec![body],
        ),
    ];
    spec.structures = vec![Structure {
        message: "answer".to_owned(),
        field: 1,
        shape: StructureShape::Tlv {
            tag: TagForm::Fixed {
                width: 1,
                endianness: None,
            },
            length: LengthForm::ShortLong,
            max_depth: 2,
            nodes: vec![
                node("/30", true, None),
                node("/30/02", false, Some(NodeClass::Constant { value: SERIAL.to_vec() })),
            ],
        },
    }];
    spec.sensitive = vec![SensitiveMark {
        message: "answer".to_owned(),
        field: "body".to_owned(),
        kind: SensitiveKind::Serial,
        path: Some("/30/02".to_owned()),
    }];
    spec
}

fn answer() -> Vec<u8> {
    let mut bytes = vec![b'R'];
    bytes.extend_from_slice(BODY);
    bytes
}

#[test]
fn given_a_marked_leaf_when_serving_with_an_identity_then_the_recorded_serial_is_replaced() {
    let recording = Recording::new(vec![
        RecordedMessage {
            direction: Direction::ClientToDevice,
            bytes: b"Q".to_vec(),
        },
        RecordedMessage {
            direction: Direction::DeviceToClient,
            bytes: answer(),
        },
    ])
    .unwrap();
    let identity = Identity::explicit(Some("ZZ000001"), None, 0, 0).unwrap();
    let plan = Plan::build(spec(), &recording)
        .unwrap()
        .with_identity(&identity, false)
        .unwrap();
    let mut state = plan.new_session();
    let reply = plan.respond(&mut state, b"Q").response.expect("resposta").bytes;
    assert_eq!(reply, b"R\x30\x0a\x02\x08ZZ000001");
}
