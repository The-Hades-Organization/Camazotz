//! Diagrama da máquina de estados da conversa, em Mermaid ou DOT (Graphviz). A saída é determinística: estados e
//! transições saem na ordem da especificação.
//!
//! Rótulo de transição: a seta do sentido (`→` do cliente para o dispositivo, `←` o inverso), o tipo de mensagem, a
//! contagem de vezes que a captura a percorreu e as marcas de papel (`handshake`, `loop`, `auth`, `closing`).

use std::fmt::Write as _;

use camazotz_spec::{Direction, Spec, StateMachine, StateTag, Transition, TransitionTag};

/// Formato do diagrama.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiagramFormat {
    Mermaid,
    Dot,
}

/// Por que o diagrama não saiu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiagramError {
    /// A especificação não tem a seção `states` (foi inferida sem sessões de tipo conhecido, ou é anterior a ela).
    NoStates,
}

impl std::fmt::Display for DiagramError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoStates => formatter.write_str("the specification has no `states` section; infer it again"),
        }
    }
}

impl std::error::Error for DiagramError {}

/// Gera o diagrama da conversa da especificação.
pub fn render_diagram(spec: &Spec, format: DiagramFormat) -> Result<String, DiagramError> {
    let machine = spec.states.as_ref().ok_or(DiagramError::NoStates)?;
    Ok(match format {
        DiagramFormat::Mermaid => mermaid(machine),
        DiagramFormat::Dot => dot(machine),
    })
}

/// Corpo Mermaid sem a cerca de código, para o relatório embutir.
pub(crate) fn mermaid(machine: &StateMachine) -> String {
    let mut out = String::from("flowchart LR\n");
    let _ = writeln!(out, "    start(( )) --> {}", node_id(&machine.initial));
    for state in &machine.states {
        let label = state_label(&state.id, &state.tags, state.ends);
        let id = node_id(&state.id);
        if state.tags.contains(&StateTag::End) {
            let _ = writeln!(out, "    {id}((\"{}\"))", mermaid_text(&label));
        } else {
            let _ = writeln!(out, "    {id}([\"{}\"])", mermaid_text(&label));
        }
    }
    for transition in &machine.transitions {
        let _ = writeln!(
            out,
            "    {} -->|\"{}\"| {}",
            node_id(&transition.from),
            mermaid_text(&transition_label(transition)),
            node_id(&transition.to)
        );
    }
    out
}

fn dot(machine: &StateMachine) -> String {
    let mut out = String::from("digraph conversation {\n    rankdir=LR;\n    node [shape=ellipse];\n");
    out.push_str("    start [shape=point];\n");
    let _ = writeln!(out, "    start -> {};", dot_quote(&machine.initial));
    for state in &machine.states {
        let shape = if state.tags.contains(&StateTag::End) {
            "doublecircle"
        } else {
            "ellipse"
        };
        let _ = writeln!(
            out,
            "    {} [shape={shape}, label={}];",
            dot_quote(&state.id),
            dot_quote(&state_label(&state.id, &state.tags, state.ends))
        );
    }
    for transition in &machine.transitions {
        let _ = writeln!(
            out,
            "    {} -> {} [label={}];",
            dot_quote(&transition.from),
            dot_quote(&transition.to),
            dot_quote(&transition_label(transition))
        );
    }
    out.push_str("}\n");
    out
}

fn state_label(id: &str, tags: &[StateTag], ends: u64) -> String {
    let mut label = id.to_string();
    for tag in tags {
        match tag {
            StateTag::Handshake => label.push_str(" (handshake)"),
            StateTag::Loop => label.push_str(" (loop)"),
            StateTag::End => {
                let _ = write!(label, " (end x{ends})");
            }
        }
    }
    label
}

fn transition_label(transition: &Transition) -> String {
    let arrow = match transition.direction {
        Direction::ClientToDevice => "→",
        Direction::DeviceToClient => "←",
    };
    let mut label = format!("{arrow} {} x{}", transition.message_type, transition.count);
    for tag in &transition.tags {
        label.push_str(match tag {
            TransitionTag::Handshake => " [handshake]",
            TransitionTag::Loop => " [loop]",
            TransitionTag::Authentication => " [auth]",
            TransitionTag::Closing => " [closing]",
        });
    }
    label
}

/// Identificador de nó Mermaid: só letras e dígitos (os ids de estado já são `s<n>`, mas a especificação é entrada).
fn node_id(state: &str) -> String {
    let cleaned: String = state.chars().filter(char::is_ascii_alphanumeric).collect();
    format!("n_{cleaned}")
}

/// Texto entre aspas no Mermaid: a aspa fecharia o rótulo, e `<`/`>` viram marcação.
fn mermaid_text(text: &str) -> String {
    text.replace('"', "#quot;").replace('<', "#lt;").replace('>', "#gt;")
}

fn dot_quote(text: &str) -> String {
    format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""))
}

#[cfg(test)]
mod tests {
    use camazotz_spec::{Confidence, Protocol, State, Transport};

    use super::*;

    fn spec(message_type: &str) -> Spec {
        let mut spec = Spec::new(Protocol {
            name: "demo".into(),
            transport: Transport::Tcp,
            device_role: camazotz_spec::DeviceRole::Server,
            port: None,
            decryption: None,
        });
        spec.states = Some(StateMachine {
            initial: "s0".into(),
            k: 2,
            sessions: 1,
            confidence: Confidence::new(0.2).expect("confiança"),
            states: vec![
                State {
                    id: "s0".into(),
                    tags: vec![],
                    ends: 0,
                },
                State {
                    id: "s1".into(),
                    tags: vec![StateTag::End],
                    ends: 1,
                },
            ],
            transitions: vec![Transition {
                from: "s0".into(),
                to: "s1".into(),
                message_type: message_type.into(),
                direction: Direction::ClientToDevice,
                count: 3,
                evidence: vec![0],
                tags: vec![TransitionTag::Closing],
            }],
            notes: vec![],
        });
        spec
    }

    #[test]
    fn given_a_machine_when_rendering_mermaid_then_states_and_the_labelled_edge_are_there() {
        let out = render_diagram(&spec("bye"), DiagramFormat::Mermaid).expect("diagrama");
        assert!(out.starts_with("flowchart LR\n"));
        assert!(out.contains("n_s0 -->|\"→ bye x3 [closing]\"| n_s1"), "{out}");
        assert!(out.contains("n_s1((\"s1 (end x1)\"))"), "{out}");
    }

    #[test]
    fn given_a_machine_when_rendering_dot_then_it_is_a_digraph_with_the_labelled_edge() {
        let out = render_diagram(&spec("bye"), DiagramFormat::Dot).expect("diagrama");
        assert!(out.starts_with("digraph conversation {"));
        assert!(
            out.contains("\"s0\" -> \"s1\" [label=\"→ bye x3 [closing]\"];"),
            "{out}"
        );
        assert!(out.contains("shape=doublecircle"), "{out}");
    }

    #[test]
    fn given_a_type_id_with_quotes_when_rendering_then_the_label_stays_well_formed() {
        let mermaid = render_diagram(&spec("say \"hi\" <now>"), DiagramFormat::Mermaid).expect("diagrama");
        assert!(mermaid.contains("say #quot;hi#quot; #lt;now#gt;"), "{mermaid}");
        let dot = render_diagram(&spec("say \"hi\""), DiagramFormat::Dot).expect("diagrama");
        assert!(dot.contains("say \\\"hi\\\""), "{dot}");
    }

    #[test]
    fn given_a_spec_without_states_when_rendering_then_it_says_so() {
        let mut bare = spec("bye");
        bare.states = None;
        assert_eq!(render_diagram(&bare, DiagramFormat::Dot), Err(DiagramError::NoStates));
    }

    #[test]
    fn given_the_same_spec_when_rendering_twice_then_the_output_is_identical() {
        let spec = spec("bye");
        assert_eq!(
            render_diagram(&spec, DiagramFormat::Mermaid),
            render_diagram(&spec, DiagramFormat::Mermaid)
        );
    }
}
