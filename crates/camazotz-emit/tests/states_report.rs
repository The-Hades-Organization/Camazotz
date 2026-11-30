//! Seção de estados no relatório: aparece só quando a especificação tem a máquina e embute o diagrama Mermaid.

use camazotz_emit::{ReportContext, render_report};
use camazotz_spec::{Confidence, DeviceRole, Direction, Protocol, Spec, State, StateMachine, Transition, Transport};

fn spec(with_states: bool) -> Spec {
    let mut spec = Spec::new(Protocol {
        name: "target-01".into(),
        transport: Transport::Tcp,
        device_role: DeviceRole::Server,
        port: Some(9000),
        decryption: None,
    });
    if with_states {
        spec.states = Some(StateMachine {
            initial: "s0".into(),
            k: 2,
            sessions: 1,
            confidence: Confidence::new(0.25).unwrap(),
            states: vec![
                State {
                    id: "s0".into(),
                    tags: vec![],
                    ends: 0,
                },
                State {
                    id: "s1".into(),
                    tags: vec![],
                    ends: 1,
                },
            ],
            transitions: vec![Transition {
                from: "s0".into(),
                to: "s1".into(),
                message_type: "hello".into(),
                direction: Direction::ClientToDevice,
                count: 1,
                evidence: vec![0],
                tags: vec![],
            }],
            notes: vec!["only one session".into()],
        });
    }
    spec
}

fn context() -> ReportContext {
    ReportContext {
        messages: Vec::new(),
        framing: None,
        entropy_flags: Vec::new(),
        unexplained: Vec::new(),
    }
}

#[test]
fn given_a_spec_with_states_when_rendering_the_report_then_it_has_the_states_section_with_a_diagram() {
    let report = render_report(&spec(true), &context());
    assert!(report.contains("## Conversation states"), "{report}");
    assert!(
        report.contains("2 states and 1 transitions from 1 session(s), k = 2"),
        "{report}"
    );
    assert!(report.contains("- only one session"), "{report}");
    assert!(report.contains("```mermaid\nflowchart LR\n"), "{report}");
}

#[test]
fn given_a_spec_without_states_when_rendering_the_report_then_there_is_no_states_section() {
    assert!(!render_report(&spec(false), &context()).contains("Conversation states"));
}
