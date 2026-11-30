//! Máquina de estados sobre os protocolos públicos do corpus: a especificação montada traz `states` válido e estável.

use std::path::PathBuf;

use camazotz_capture::{Capture, DeviceRole, Options};
use camazotz_infer::{DEFAULT_MAX_FLOW_BYTES, Flow, infer_spec};
use camazotz_spec::{DeviceRole as SpecRole, Protocol, Spec, Transport};

fn build(name: &str, transport: Transport, port: u16) -> Spec {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../corpus")
        .join(name)
        .join("capture.pcap");
    let capture = Capture::open(path).expect("abrir a captura do corpus");
    let messages = capture
        .messages(Options::new(DeviceRole::Server))
        .expect("iniciar a leitura");
    let flows = Flow::collect(messages, DEFAULT_MAX_FLOW_BYTES).expect("ler as mensagens");
    let protocol = Protocol {
        name: format!("corpus-{name}"),
        transport,
        device_role: SpecRole::Server,
        port: Some(port),
        decryption: None,
    };
    infer_spec(protocol, &flows).expect("especificação válida")
}

fn assert_states(spec: &Spec) {
    let machine = spec.states.as_ref().expect("a especificação traz a máquina de estados");
    assert_eq!(machine.initial, "s0");
    assert!(machine.states.len() >= 2);
    assert!(!machine.transitions.is_empty());
    for transition in &machine.transitions {
        assert!(transition.count >= 1);
        assert!(!transition.evidence.is_empty());
    }
    // Determinismo do autômato: a consulta resolve cada transição ao próprio destino.
    for transition in &machine.transitions {
        assert_eq!(
            machine.next(&transition.from, &transition.message_type),
            Some(transition.to.as_str())
        );
    }
    spec.validate().expect("a especificação com estados é válida");
    let json = spec.to_json().expect("serializar");
    assert_eq!(&Spec::from_json(&json).expect("ler de volta"), spec);
}

#[test]
fn given_the_modbus_capture_when_building_the_spec_then_it_has_a_valid_state_machine() {
    assert_states(&build("modbus", Transport::Tcp, 502));
}

#[test]
fn given_the_mqtt_capture_when_building_the_spec_then_it_has_a_valid_state_machine() {
    assert_states(&build("mqtt", Transport::Tcp, 1883));
}

#[test]
fn given_the_same_capture_when_building_twice_then_the_state_machine_is_identical() {
    let first = build("mqtt", Transport::Tcp, 1883);
    let second = build("mqtt", Transport::Tcp, 1883);
    assert_eq!(first.states, second.states);
}
