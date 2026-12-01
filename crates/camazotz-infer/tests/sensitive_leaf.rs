//! Folha TLV com cara de valor sensível ganha marca com caminho.

use camazotz_infer::detect_sensitive;
use camazotz_spec::{
    Confidence, DeviceRole, Direction, Endianness, Field, LengthForm, MessageRole, MessageType, NodeClass, Protocol,
    SemanticClass, SensitiveKind, Spec, Structure, StructureNode, StructureShape, TagForm, Transport,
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
    spec
}

#[test]
fn given_a_serial_in_a_tlv_leaf_when_detecting_then_the_mark_carries_the_leaf_path() {
    let marks = detect_sensitive(&spec());
    let leaf: Vec<_> = marks
        .iter()
        .filter_map(|mark| Some((mark.path.as_deref()?, mark.field.as_str(), mark.kind)))
        .collect();
    assert_eq!(leaf, [("/30/02", "body", SensitiveKind::Serial)]);
}
