//! Estruturas aninhadas inferidas do corpus: o `nesttlv` as tem; os demais corpora ficam sem a seção.

use std::path::PathBuf;

use camazotz_capture::{Capture, DeviceRole, Options};
use camazotz_infer::{DEFAULT_MAX_FLOW_BYTES, Flow, infer_spec};
use camazotz_spec::{
    DeviceRole as SpecRole, NodeClass, Protocol, Spec, Structure, StructureNode, StructureShape, Transport,
};

fn spec_of(name: &str, transport: Transport) -> Spec {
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
        port: None,
        decryption: None,
    };
    infer_spec(protocol, &flows).expect("especificação válida")
}

fn nodes(structure: &Structure) -> &[StructureNode] {
    match &structure.shape {
        StructureShape::Tlv { nodes, .. } => nodes,
        StructureShape::Records { .. } => &[],
    }
}

fn node<'a>(structure: &'a Structure, path: &str) -> &'a StructureNode {
    nodes(structure)
        .iter()
        .find(|node| node.path == path)
        .unwrap_or_else(|| panic!("nó {path} ausente"))
}

#[test]
fn given_the_nesttlv_capture_when_inferring_then_requests_and_responses_are_two_types_each_way() {
    let spec = spec_of("nesttlv", Transport::Udp);
    let to_device = spec
        .messages
        .iter()
        .filter(|message| message.direction == camazotz_spec::Direction::ClientToDevice)
        .count();
    assert_eq!(to_device, 2, "tipos de pedido");
    assert_eq!(spec.messages.len(), 4, "tipos no total");
}

#[test]
fn given_the_nesttlv_capture_when_inferring_then_get_messages_carry_a_tlv_tree_by_path() {
    let spec = spec_of("nesttlv", Transport::Udp);
    let tlv = spec
        .structures
        .iter()
        .filter(|structure| matches!(structure.shape, StructureShape::Tlv { .. }))
        .count();
    assert_eq!(tlv, 2, "pedido e resposta do get");
    let request = spec
        .structures
        .iter()
        .find(|structure| {
            matches!(structure.shape, StructureShape::Tlv { .. })
                && spec
                    .messages
                    .iter()
                    .any(|m| m.id == structure.message && m.direction == camazotz_spec::Direction::ClientToDevice)
        })
        .expect("estrutura do pedido");
    assert!(node(request, "/30").constructed);
    assert!(node(request, "/30/a0/30/30").constructed);
    assert!(matches!(
        node(request, "/30/02").class,
        Some(NodeClass::Constant { .. })
    ));
    assert!(matches!(
        node(request, "/30/a0/30/30[]/06").class,
        Some(NodeClass::Identifier { .. })
    ));
}

#[test]
fn given_the_nesttlv_capture_when_inferring_then_the_request_id_is_an_echo_in_the_response() {
    let spec = spec_of("nesttlv", Transport::Udp);
    let response = spec
        .structures
        .iter()
        .find(|structure| {
            matches!(structure.shape, StructureShape::Tlv { .. })
                && spec
                    .messages
                    .iter()
                    .any(|m| m.id == structure.message && m.responds_to.is_some())
        })
        .expect("estrutura da resposta");
    match &node(response, "/30/a2/02").class {
        Some(NodeClass::Echo { request_path, .. }) => assert_eq!(request_path.as_deref(), Some("/30/a0/02")),
        other => panic!("esperava eco, veio {other:?}"),
    }
}

#[test]
fn given_the_nesttlv_spec_when_serializing_then_it_round_trips_equal() {
    let spec = spec_of("nesttlv", Transport::Udp);
    let json = serde_json::to_string(&spec).expect("serializar");
    let back: Spec = serde_json::from_str(&json).expect("ler de volta");
    assert_eq!(back, spec);
}

#[test]
fn given_corpora_without_nested_blocks_when_inferring_then_no_structures_are_added() {
    for (name, transport) in [
        ("modbus", Transport::Tcp),
        ("mqtt", Transport::Tcp),
        ("crcframe", Transport::Tcp),
        ("textrpc", Transport::Tcp),
        ("textrpc-keyed", Transport::Tcp),
        ("bannerbin", Transport::Tcp),
        ("headertext", Transport::Tcp),
        ("xorlen", Transport::Tcp),
        ("dns", Transport::Udp),
    ] {
        let spec = spec_of(name, transport);
        assert!(spec.structures.is_empty(), "{name} ganhou estruturas");
    }
}

#[test]
fn given_the_nesttlv_table_response_when_inferring_then_records_follow_a_count_field() {
    let spec = spec_of("nesttlv", Transport::Udp);
    let table = spec
        .structures
        .iter()
        .find(|structure| matches!(structure.shape, StructureShape::Records { .. }))
        .expect("estrutura de registros");
    let StructureShape::Records { count_field, record } = &table.shape else {
        unreachable!()
    };
    assert_eq!(*count_field, Some(2));
    assert_eq!(table.field, 3);
    assert_eq!(record.iter().map(|field| field.width).sum::<usize>(), 6);
    assert!(
        record
            .iter()
            .any(|field| field.semantics == camazotz_spec::SemanticClass::Counter)
    );
}
