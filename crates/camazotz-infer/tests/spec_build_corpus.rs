//! Montagem da especificação sobre o corpus público: o encadeamento inteiro e o round trip JSON.

use std::path::PathBuf;

use camazotz_capture::{Capture, DeviceRole, Options};
use camazotz_infer::{DEFAULT_MAX_FLOW_BYTES, Flow, infer_spec};
use camazotz_spec::{DeviceRole as SpecRole, Protocol, SemanticClass, Spec, Transport};

fn corpus_dir(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../corpus")
        .join(name)
}

fn build(name: &str, transport: Transport, port: u16) -> Spec {
    let capture = Capture::open(corpus_dir(name).join("capture.pcap")).expect("abrir a captura do corpus");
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

fn assert_round_trip(spec: &Spec) {
    let json = spec.to_json().expect("serializar");
    let back = Spec::from_json(&json).expect("ler de volta");
    assert_eq!(&back, spec, "o JSON não volta igual");
    // Segunda volta: a saída é estável.
    assert_eq!(back.to_json().expect("serializar de novo"), json);
}

fn assert_complete(spec: &Spec) {
    assert!(!spec.messages.is_empty());
    let classified = spec
        .messages
        .iter()
        .flat_map(|message| &message.fields)
        .filter(|field| field.semantics != SemanticClass::Unknown)
        .count();
    assert!(classified > 0, "nenhum campo classificado");
    for message in &spec.messages {
        assert!(!message.fields.is_empty(), "{}: tipo sem campos", message.id);
        for field in &message.fields {
            assert!((0.0..=1.0).contains(&field.confidence.get()));
            assert!(
                !field.evidence.is_empty(),
                "{}.{}: sem evidência",
                message.id,
                field.name
            );
        }
    }
}

#[test]
fn given_the_modbus_capture_when_building_the_spec_then_it_round_trips_through_json() {
    let spec = build("modbus", Transport::Tcp, 502);
    assert_complete(&spec);
    assert_round_trip(&spec);
}

#[test]
fn given_the_mqtt_capture_when_building_the_spec_then_it_round_trips_through_json() {
    let spec = build("mqtt", Transport::Tcp, 1883);
    assert_complete(&spec);
    assert_round_trip(&spec);
}

#[test]
fn given_the_dns_capture_when_building_the_spec_then_it_round_trips_through_json() {
    let spec = build("dns", Transport::Udp, 53);
    assert_complete(&spec);
    assert_round_trip(&spec);
}

#[test]
fn given_the_modbus_spec_when_reading_the_json_then_every_semantic_class_is_one_the_model_knows() {
    let spec = build("modbus", Transport::Tcp, 502);
    let json = spec.to_json().expect("serializar");
    let value: serde_json::Value = serde_json::from_str(&json).expect("JSON");
    let classes: std::collections::BTreeSet<&str> = value["messages"]
        .as_array()
        .expect("mensagens")
        .iter()
        .flat_map(|message| message["fields"].as_array().expect("campos"))
        .map(|field| field["class"].as_str().expect("class"))
        .collect();
    for class in &classes {
        assert!(
            [
                "constant",
                "size",
                "counter",
                "enumeration",
                "string",
                "echo",
                "timestamp",
                "volatile",
                "unknown",
            ]
            .contains(class),
            "{class}"
        );
    }
    assert!(classes.contains("constant") && classes.contains("size"));
}
