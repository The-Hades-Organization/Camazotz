//! O relatório e o crate nom não mostram o valor de uma folha TLV marcada.

use camazotz_emit::{NomOptions, RecordedMessage, ReportContext, generate_nom, render_report};
use camazotz_spec::{
    Confidence, DeviceRole, Direction, Endianness, Field, FieldRule, LengthForm, MessageRole, MessageType, NodeClass,
    Protocol, SemanticClass, SensitiveKind, SensitiveMark, SizeRule, SizeSpan, Spec, Structure, StructureNode,
    StructureShape, TagForm, Transport,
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

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn given_a_marked_leaf_when_rendering_then_the_example_is_masked() {
    let context = ReportContext {
        messages: vec![answer()],
        ..ReportContext::default()
    };
    let report = render_report(&spec(), &context);
    assert!(report.contains("example masked (serial)"), "{report}");
    assert!(!report.contains("4f 52 49 47"), "{report}");
    assert!(!report.contains("ORIG0001"), "{report}");
}

#[test]
fn given_a_marked_leaf_when_recording_messages_then_only_its_value_is_zeroed() {
    let options = NomOptions {
        name: None,
        recorded: vec![RecordedMessage {
            direction: Direction::DeviceToClient,
            type_id: "answer".to_owned(),
            bytes: answer(),
        }],
    };
    let emitted = generate_nom(&spec(), &options).unwrap();
    let recorded = emitted
        .files
        .iter()
        .find(|file| file.path == "tests/messages.txt")
        .unwrap();
    assert!(!recorded.contents.contains(&hex(SERIAL)), "{}", recorded.contents);
    let zeroed = format!("{}{}", hex(b"R\x30\x0a\x02\x08"), "00".repeat(SERIAL.len()));
    assert!(recorded.contents.contains(&zeroed), "{}", recorded.contents);
}

/// `start | size (2) | owner (size bytes) | pin (4)`; a referência tem `owner` de 4 bytes.
fn sized_spec(marked: &str) -> Spec {
    let mut spec = spec();
    let owner = Field {
        width_from: Some(1),
        ..field("owner", 3, 4, SemanticClass::Unknown)
    };
    spec.messages[1] = message(
        "answer",
        Direction::DeviceToClient,
        MessageRole::Response,
        b'R',
        vec![
            field("size", 1, 2, SemanticClass::Unknown),
            owner,
            field("pin", 7, 4, SemanticClass::Unknown),
        ],
    );
    spec.structures = Vec::new();
    spec.sensitive = vec![SensitiveMark {
        message: "answer".to_owned(),
        field: marked.to_owned(),
        kind: SensitiveKind::Serial,
        path: None,
    }];
    spec
}

fn recorded_lines(spec: &Spec, bytes: &[u8]) -> String {
    let options = NomOptions {
        name: None,
        recorded: vec![RecordedMessage {
            direction: Direction::DeviceToClient,
            type_id: "answer".to_owned(),
            bytes: bytes.to_vec(),
        }],
    };
    let emitted = generate_nom(spec, &options).unwrap();
    emitted
        .files
        .iter()
        .find(|file| file.path == "tests/messages.txt")
        .map(|file| file.contents.clone())
        .unwrap_or_default()
}

#[test]
fn given_a_marked_field_sized_by_another_when_it_is_longer_than_the_reference_then_no_byte_of_it_is_written() {
    let recorded = recorded_lines(&sized_spec("owner"), b"R\x00\x0aABCDEFGHIJ1234");
    let expected = format!("{}{}{}", hex(b"R\x00\x0a"), "00".repeat(10), hex(b"1234"));
    assert!(recorded.contains(&expected), "{recorded}");
}

#[test]
fn given_a_marked_field_after_a_sized_one_when_recording_then_it_is_zeroed_where_the_message_has_it() {
    let recorded = recorded_lines(&sized_spec("pin"), b"R\x00\x0aABCDEFGHIJ1234");
    let expected = format!("{}{}", hex(b"R\x00\x0aABCDEFGHIJ"), "00".repeat(4));
    assert!(recorded.contains(&expected), "{recorded}");
}

#[test]
fn given_a_marked_message_that_does_not_resolve_when_recording_then_it_is_left_out() {
    let recorded = recorded_lines(&sized_spec("owner"), b"R\x00\x40ABCDEF");
    assert!(recorded.is_empty(), "{recorded}");
}

#[test]
fn given_a_marked_delimited_field_when_it_is_longer_than_the_reference_then_no_byte_of_it_is_written() {
    let mut spec = sized_spec("owner");
    spec.messages[1].fields.truncate(1);
    spec.messages[1].fields.push(Field {
        delimiter: Some(b' '),
        ..field("owner", 1, 4, SemanticClass::Unknown)
    });
    let recorded = recorded_lines(&spec, b"RABCDEFGHIJ ");
    let expected = format!("{}{}{}", hex(b"R"), "00".repeat(10), hex(b" "));
    assert!(recorded.contains(&expected), "{recorded}");
}

/// Como `sized_spec`, mas `owner` é medido só pela regra `next_field` de `size`.
fn rule_sized_spec(marked: &str) -> Spec {
    let mut spec = sized_spec(marked);
    let fields = &mut spec.messages[1].fields;
    fields[1].semantics = SemanticClass::Size;
    fields[1].rule = Some(FieldRule::Size(SizeRule {
        span: SizeSpan::NextField,
        scale: 1,
        delta: 0,
    }));
    fields[2].width_from = None;
    spec
}

#[test]
fn given_a_marked_field_measured_only_by_a_size_rule_when_recording_then_no_byte_of_it_is_written() {
    let recorded = recorded_lines(&rule_sized_spec("owner"), b"R\x00\x0aABCDEFGHIJ1234");
    assert!(recorded.is_empty(), "{recorded}");
}

#[test]
fn given_a_marked_field_after_one_measured_only_by_a_size_rule_when_recording_then_the_message_is_left_out() {
    let recorded = recorded_lines(&rule_sized_spec("pin"), b"R\x00\x0aABCDEFGHIJ1234");
    assert!(recorded.is_empty(), "{recorded}");
}

#[test]
fn given_a_marked_tail_of_a_size_window_when_recording_then_the_message_is_left_out() {
    for span in [SizeSpan::AfterField, SizeSpan::WholeMessage] {
        let mut spec = rule_sized_spec("owner");
        let fields = &mut spec.messages[1].fields;
        fields.truncate(3);
        fields[1].rule = Some(FieldRule::Size(SizeRule {
            span,
            scale: 1,
            delta: 0,
        }));
        let recorded = recorded_lines(&spec, b"R\x00\x0aABCDEFGHIJ");
        assert!(recorded.is_empty(), "{span:?}: {recorded}");
    }
}
