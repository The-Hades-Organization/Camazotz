//! Detectores de checksum e de id de sessão contra o corpus público: o protocolo `crcframe` os tem; os demais
//! protocolos do corpus não, e nenhum deles pode receber essas classes.

use std::path::PathBuf;

use camazotz_capture::{Capture, DeviceRole, Options};
use camazotz_infer::{DEFAULT_MAX_FLOW_BYTES, Flow, infer_spec};
use camazotz_spec::{
    ChecksumAlgorithm, ChecksumPosition, CrcParams, DeviceRole as SpecRole, Endianness, FieldRule, Protocol,
    SemanticClass, SessionIdRule, SessionOrigin, Spec, Transport,
};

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

fn crcframe() -> Spec {
    build("crcframe", Transport::Tcp, 7500)
}

/// Tipos do crcframe em que o checksum é detectável: os que têm mensagens diferentes o bastante entre si (o pedido de
/// hello é sempre igual, então o CRC dele é constante).
const CHECKSUM_TYPES: [&str; 7] = [
    "to_device.op_0x02",
    "to_device.op_0x03",
    "to_device.op_0x04",
    "from_device.op_0x81",
    "from_device.op_0x82",
    "from_device.op_0x83",
    "from_device.op_0x84",
];

#[test]
fn given_the_crcframe_corpus_when_inferring_then_the_trailing_crc_is_a_checksum_field() {
    let spec = crcframe();
    for id in CHECKSUM_TYPES {
        let message = spec
            .messages
            .iter()
            .find(|message| message.id == id)
            .unwrap_or_else(|| panic!("tipo {id} ausente"));
        let last = message.fields.last().unwrap_or_else(|| panic!("{id} sem campos"));
        assert_eq!(last.semantics, SemanticClass::Checksum, "{id}: último campo");
        assert_eq!(last.width, 2, "{id}");
        assert_eq!(last.endianness, Endianness::Little, "{id}");
        let Some(FieldRule::Checksum(rule)) = last.rule else {
            panic!("{id}: regra de checksum esperada");
        };
        assert_eq!(rule.algorithm, ChecksumAlgorithm::Crc(CrcParams::CRC16_MODBUS), "{id}");
        assert_eq!((rule.start, rule.position), (0, ChecksumPosition::End), "{id}");
        assert!(last.confidence.get() > 0.9, "{id}: confiança {}", last.confidence.get());
        assert!(!last.evidence.is_empty(), "{id}: sem evidência");
        let checksums = message
            .fields
            .iter()
            .filter(|field| field.semantics == SemanticClass::Checksum)
            .count();
        assert_eq!(checksums, 1, "{id}: um checksum só");
    }
}

#[test]
fn given_the_other_corpus_protocols_when_inferring_then_no_field_is_a_checksum_or_session_id() {
    let specs = [
        build("modbus", Transport::Tcp, 502),
        build("dns", Transport::Udp, 53),
        build("mqtt", Transport::Tcp, 1883),
        build("textrpc", Transport::Tcp, 7400),
    ];
    for spec in specs {
        for message in &spec.messages {
            for field in &message.fields {
                assert!(
                    !matches!(field.semantics, SemanticClass::Checksum | SemanticClass::SessionId),
                    "{} {}: {:?} inventado em {} +{} ({}): {:?}",
                    spec.protocol.name,
                    message.id,
                    field.semantics,
                    field.name,
                    field.offset,
                    field.width,
                    field.evidence
                );
            }
        }
    }
}

#[test]
fn given_the_crcframe_corpus_when_inferring_then_the_session_id_is_assigned_by_the_device() {
    let spec = crcframe();
    let mut seen = 0;
    for message in &spec.messages {
        // O pedido de hello leva o id zero, igual em todas as mensagens: constante.
        if message.id == "to_device.op_0x01" {
            continue;
        }
        let field = message
            .fields
            .iter()
            .find(|field| field.offset == 2 && field.width == 4)
            .unwrap_or_else(|| panic!("{}: campo do id de sessão ausente", message.id));
        assert_eq!(field.semantics, SemanticClass::SessionId, "{}", message.id);
        assert_eq!(
            field.rule,
            Some(FieldRule::SessionId(SessionIdRule {
                origin: SessionOrigin::Device
            })),
            "{}",
            message.id
        );
        seen += 1;
    }
    assert_eq!(seen, 7);
}
