//! A máscara da especificação troca o valor de uma folha TLV marcada.

use camazotz_capture::{MaskRules, Masker, mask_spec};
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

#[test]
fn given_a_marked_leaf_when_masking_then_the_serial_leaves_the_node_and_the_field() {
    let mut spec = spec();
    mask_spec(
        &mut spec,
        &MaskRules::builtin(),
        &mut Masker::new(MaskRules::builtin(), 1),
    );
    let SemanticClass::Constant { value } = &spec.messages[1].fields[1].semantics else {
        panic!("o campo continua constante");
    };
    assert_eq!(value[..4], BODY[..4], "os cabeçalhos dos blocos ficam");
    assert_eq!(value.len(), BODY.len());
    assert_ne!(&value[4..], SERIAL);
    let StructureShape::Tlv { nodes, .. } = &spec.structures[0].shape else {
        panic!("a estrutura continua TLV");
    };
    let Some(NodeClass::Constant { value: node }) = &nodes[1].class else {
        panic!("a folha continua constante");
    };
    assert_eq!(node[..], value[4..], "nó e campo recebem o mesmo fictício");
}
