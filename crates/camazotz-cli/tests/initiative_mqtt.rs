//! O corpus MQTT: as confirmações do servidor que vêm logo depois do pedido são respostas pareadas, nunca mensagens
//! espontâneas periódicas.

use std::path::Path;
use std::process::Command;

use serde_json::Value;

#[test]
fn given_the_mqtt_corpus_then_acknowledgements_are_paired_and_not_initiative() {
    let capture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/mqtt/capture.pcap");
    let spec_path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("initiative-mqtt-{}.json", std::process::id()));
    let output = Command::new(env!("CARGO_BIN_EXE_camazotz"))
        .args([
            "infer",
            capture.to_str().expect("UTF-8"),
            "-o",
            spec_path.to_str().expect("UTF-8"),
        ])
        .output()
        .expect("run the camazotz binary");
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let spec: Value = serde_json::from_slice(&std::fs::read(&spec_path).expect("read the spec")).expect("valid JSON");
    let messages = spec["messages"].as_array().expect("messages");
    // CONNACK (0x20), SUBACK (0x90), PUBACK (0x40) e PINGRESP (0xd0) respondem ao pedido anterior. O opcode guarda os
    // bits de flag: o SUBSCRIBE é 0x82 e o PUBACK responde ao PUBLISH de QoS 1 (0x32), não ao de QoS 0 (0x30).
    let expected = [
        ("from_device.op_0x20", "to_device.op_0x10"),
        ("from_device.op_0x90", "to_device.op_0x82"),
        ("from_device.op_0xd0", "to_device.op_0xc0"),
        ("from_device.op_0x40", "to_device.op_0x32"),
    ];
    for (id, request) in expected {
        let message = messages
            .iter()
            .find(|m| m["id"] == id)
            .unwrap_or_else(|| panic!("{id} not inferred"));
        assert_eq!(message["responds_to"], request, "{id} is not paired");
        assert!(
            message.get("initiative").is_none_or(Value::is_null),
            "{id} was marked as initiative"
        );
    }
}
