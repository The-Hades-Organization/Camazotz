//! A seção de corpo JSON do relatório.

use camazotz_emit::{ReportContext, render_report};
use camazotz_spec::{
    BodySchema, Confidence, DeviceRole, Direction, Endianness, Field, JsonClass, JsonField, JsonTimestampFormat,
    JsonType, MessageBody, MessageRole, MessageType, NumericRange, Protocol, SemanticClass, Spec, Transport,
};

fn spec() -> Spec {
    let mut spec = Spec::new(Protocol {
        name: "target-01".to_owned(),
        transport: Transport::Tcp,
        device_role: DeviceRole::Server,
        port: None,
        decryption: None,
    });
    spec.messages = vec![MessageType {
        id: "status".to_owned(),
        opcode: None,
        direction: Direction::DeviceToClient,
        role: MessageRole::Response,
        responds_to: None,
        responds_to_also: Vec::new(),
        answered_opcodes: Vec::new(),
        type_key: None,
        fidelity: None,
        segmentation: None,
        initiative: None,
        fields: vec![Field {
            name: "body".to_owned(),
            offset: 0,
            width: 2,
            endianness: Endianness::Big,
            semantics: SemanticClass::Unknown,
            confidence: Confidence::new(1.0).unwrap(),
            evidence: Vec::new(),
            rule: None,
            delimiter: None,
            width_from: None,
        }],
    }];
    let json = |path: &str, json_type, optional, range, semantics| JsonField {
        path: path.to_owned(),
        json_type,
        optional,
        range,
        length: None,
        semantics,
        confidence: Confidence::new(0.9).unwrap(),
        evidence: Vec::new(),
    };
    spec.bodies = vec![MessageBody {
        message: "status".to_owned(),
        field: 0,
        schema: BodySchema::Json {
            fields: vec![
                json(
                    "$.epoch",
                    JsonType::Integer,
                    false,
                    Some(NumericRange { min: 1.0, max: 9.0 }),
                    JsonClass::Timestamp {
                        format: JsonTimestampFormat::EpochSeconds,
                    },
                ),
                json(
                    "$.tag",
                    JsonType::String,
                    true,
                    None,
                    JsonClass::Echo {
                        request_path: "$.id".to_owned(),
                    },
                ),
            ],
        },
    }];
    spec
}

#[test]
fn given_a_json_body_when_rendering_then_each_path_has_a_row_with_type_requirement_and_class() {
    let report = render_report(&spec(), &ReportContext::default());
    assert!(report.contains("### JSON body in field `body`"), "{report}");
    assert!(
        report.contains("| `$.epoch` | integer | yes | 1 to 9 | timestamp (epoch seconds) | 0.90 |"),
        "{report}"
    );
    assert!(
        report.contains("| `$.tag` | string | no | - | echo of `$.id` | 0.90 |"),
        "{report}"
    );
}

#[test]
fn given_a_spec_without_bodies_when_rendering_then_there_is_no_json_section() {
    let mut plain = spec();
    plain.bodies.clear();
    assert!(!render_report(&plain, &ReportContext::default()).contains("JSON body"));
}
