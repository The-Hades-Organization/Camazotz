//! A seção de estruturas aninhadas do relatório: a árvore indentada, o exemplo e o mascaramento.

use camazotz_emit::{ReportContext, render_report};
use camazotz_spec::{
    Confidence, DeviceRole, Direction, Endianness, Field, IdentifierEncoding, LengthForm, MessageRole, MessageType,
    NodeClass, Protocol, SemanticClass, Spec, Structure, StructureNode, StructureShape, TagForm, Transport,
};

/// `30 07 | 06 03 2b 06 01 | 04 00`: um bloco com um identificador (1.3.6.1) e um valor vazio.
const MESSAGE: [u8; 11] = [0x30, 0x09, 0x06, 0x03, 0x2b, 0x06, 0x01, 0x04, 0x02, b'o', b'k'];

fn node(path: &str, constructed: bool, class: Option<NodeClass>) -> StructureNode {
    StructureNode {
        path: path.to_owned(),
        constructed,
        occurs: None,
        class,
        length_range: None,
        confidence: None,
        evidence: if constructed { Vec::new() } else { vec![0] },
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
    spec.messages = vec![MessageType {
        id: "get".to_owned(),
        opcode: None,
        direction: Direction::ClientToDevice,
        role: MessageRole::Request,
        responds_to: None,
        responds_to_also: Vec::new(),
        answered_opcodes: Vec::new(),
        type_key: None,
        fidelity: None,
        initiative: None,
        segmentation: None,
        fields: vec![Field {
            name: "body".to_owned(),
            offset: 0,
            width: MESSAGE.len(),
            endianness: Endianness::Big,
            semantics: SemanticClass::Unknown,
            confidence: Confidence::new(1.0).unwrap(),
            evidence: Vec::new(),
            rule: None,
            delimiter: None,
            width_from: None,
        }],
    }];
    spec.structures = vec![Structure {
        message: "get".to_owned(),
        field: 0,
        shape: StructureShape::Tlv {
            tag: TagForm::Fixed {
                width: 1,
                endianness: None,
            },
            length: LengthForm::ShortLong,
            max_depth: 2,
            nodes: vec![
                node("/30", true, None),
                node(
                    "/30/06",
                    false,
                    Some(NodeClass::Identifier {
                        encoding: IdentifierEncoding::Base128,
                    }),
                ),
                node("/30/04", false, Some(NodeClass::Unknown)),
            ],
        },
    }];
    spec
}

fn context() -> ReportContext {
    ReportContext {
        messages: vec![MESSAGE.to_vec()],
        ..ReportContext::default()
    }
}

#[test]
fn given_a_tlv_structure_when_rendering_then_the_tree_is_indented_with_class_and_example() {
    let report = render_report(&spec(), &context());
    assert!(report.contains("### Nested blocks in field `body`"), "{report}");
    assert!(report.contains("/30: block\n"), "{report}");
    assert!(
        report.contains("  /30/06: identifier (base 128), example 1.3.6.1\n"),
        "{report}"
    );
    assert!(report.contains("  /30/04: unknown, example 6f 6b\n"), "{report}");
}
