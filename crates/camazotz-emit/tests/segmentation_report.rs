//! Subseção de segmentação no relatório: método, concordância, uma linha por fronteira em disputa e o aviso de
//! concordância baixa.

use camazotz_emit::{LOW_AGREEMENT_THRESHOLD, ReportContext, render_report};
use camazotz_spec::{
    BoundaryProposer, Confidence, DeviceRole, Direction, DisputedBoundary, Endianness, Field, MessageRole, MessageType,
    Protocol, Segmentation, SegmentationMethod, SemanticClass, Spec, Transport,
};

const SAMPLE: [u8; 12] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];

fn field(name: &str, offset: usize, evidence: Vec<usize>) -> Field {
    Field {
        name: name.to_owned(),
        offset,
        width: 4,
        endianness: Endianness::Big,
        semantics: SemanticClass::Unknown,
        confidence: Confidence::new(0.9).unwrap(),
        evidence,
        rule: None,
        delimiter: None,
        width_from: None,
    }
}

fn spec(agreement: f64, disputed: Vec<DisputedBoundary>) -> Spec {
    let mut spec = Spec::new(Protocol {
        name: "target-01".into(),
        transport: Transport::Tcp,
        device_role: DeviceRole::Server,
        port: Some(9000),
        decryption: None,
    });
    spec.messages.push(MessageType {
        id: "to_device.read".into(),
        opcode: None,
        type_key: None,
        direction: Direction::ClientToDevice,
        role: MessageRole::Request,
        responds_to: None,
        responds_to_also: Vec::new(),
        answered_opcodes: Vec::new(),
        fidelity: None,
        segmentation: Some(Segmentation {
            method: SegmentationMethod::Consensus,
            agreement,
            disputed,
        }),
        initiative: None,
        fields: vec![field("a", 0, vec![0]), field("b", 4, vec![0]), field("c", 8, vec![0])],
    });
    spec
}

fn context(messages: Vec<Vec<u8>>) -> ReportContext {
    ReportContext {
        messages,
        framing: None,
        entropy_flags: Vec::new(),
        unexplained: Vec::new(),
    }
}

fn by_alignment(offset: usize) -> DisputedBoundary {
    DisputedBoundary {
        offset,
        proposed_by: BoundaryProposer::Alignment,
        support: None,
    }
}

fn by_delta(offset: usize, support: f64) -> DisputedBoundary {
    DisputedBoundary {
        offset,
        proposed_by: BoundaryProposer::Delta,
        support: Some(support),
    }
}

#[test]
fn given_a_disputed_boundary_when_reporting_then_the_row_has_offset_proposer_support_and_bytes_around() {
    let spec = spec(0.83, vec![by_delta(6, 0.71), by_alignment(2)]);
    let report = render_report(&spec, &context(vec![SAMPLE.to_vec()]));
    assert!(report.contains("### Segmentation"), "{report}");
    assert!(
        report.contains("Method: consensus. Agreement: 83% of the proposed boundaries."),
        "{report}"
    );
    assert!(
        report.contains("| 6 | delta | 71% | ... 02 03 04 05 \\| 06 07 08 09 ... |"),
        "{report}"
    );
    assert!(
        report.contains("| 2 | alignment | - | 00 01 \\| 02 03 04 05 ... |"),
        "{report}"
    );
}

#[test]
fn given_no_example_message_when_reporting_then_the_bytes_column_is_a_dash() {
    let report = render_report(&spec(0.8, vec![by_alignment(6)]), &context(Vec::new()));
    assert!(report.contains("| 6 | alignment | - | - |"), "{report}");
}

#[test]
fn given_agreement_below_the_threshold_when_reporting_then_the_warnings_name_the_type() {
    let report = render_report(&spec(0.3, vec![by_alignment(6)]), &context(Vec::new()));
    let warnings = report.split("## Warnings").nth(1).expect("warnings section");
    assert!(
        warnings.contains("Low segmentation agreement: `to_device.read` has 30%"),
        "{warnings}"
    );
}

#[test]
fn given_agreement_at_the_threshold_when_reporting_then_there_is_no_low_agreement_warning() {
    let report = render_report(
        &spec(LOW_AGREEMENT_THRESHOLD, vec![by_alignment(6)]),
        &context(Vec::new()),
    );
    assert!(!report.contains("Low segmentation agreement"), "{report}");
}
