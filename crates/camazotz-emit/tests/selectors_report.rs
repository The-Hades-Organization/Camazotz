//! Seção de seletores no relatório: aparece só para o tipo de pedido que a spec lista em `selectors`.

use camazotz_emit::{ReportContext, render_report};
use camazotz_spec::{
    Confidence, DeviceRole, Direction, Endianness, Field, MessageRole, MessageType, Protocol, Selector, SelectorSource,
    SemanticClass, Spec, Transport, TypeSelectors,
};

fn spec(with_selectors: bool) -> Spec {
    let mut spec = Spec::new(Protocol {
        name: "target-01".into(),
        transport: Transport::Tcp,
        device_role: DeviceRole::Server,
        port: Some(9000),
        decryption: None,
    });
    spec.messages = vec![MessageType {
        id: "item-request".into(),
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
        fields: vec![Field {
            name: "path".into(),
            offset: 0,
            width: 8,
            endianness: Endianness::Big,
            semantics: SemanticClass::Unknown,
            confidence: Confidence::new(1.0).unwrap(),
            evidence: Vec::new(),
            rule: None,
            delimiter: None,
            width_from: None,
        }],
    }];
    if with_selectors {
        spec.selectors = vec![TypeSelectors {
            message: "item-request".into(),
            selectors: vec![Selector {
                source: SelectorSource::Field { field: 0 },
                echoed: true,
                distinct_values: 12,
                coverage: 0.9,
                confidence: Confidence::new(0.8).unwrap(),
                evidence: vec![0, 2],
            }],
        }];
    }
    spec
}

#[test]
fn given_a_spec_with_selectors_when_rendering_the_report_then_the_type_lists_them() {
    let report = render_report(&spec(true), &ReportContext::default());
    assert!(report.contains("### Selectors"), "{report}");
    assert!(report.contains("| field path | yes | 12 | 0.90 | 0.80 |"), "{report}");
}

#[test]
fn given_a_spec_without_selectors_when_rendering_the_report_then_there_is_no_selectors_section() {
    assert!(!render_report(&spec(false), &ReportContext::default()).contains("Selectors"));
}
