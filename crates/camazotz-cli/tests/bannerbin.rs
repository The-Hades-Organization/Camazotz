//! O corpus `bannerbin` (o dispositivo fala primeiro, repete um reporte a cada segundo e o cliente manda pedidos em
//! rajada): a saudação e o reporte periódico são iniciativa do dispositivo, mas as respostas aos pedidos não são, e a
//! medida enxerga os pares pedido/resposta.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;

/// Valor do opcode (com a máscara de 4 bits) dos tipos do dispositivo: saudação, reporte, nível e leitura/estado.
const GREETING: u64 = 0x40;
const REPORT: u64 = 0x50;
const LEVEL_RESPONSE: u64 = 0x60;
const READ_RESPONSE: u64 = 0x70;

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_camazotz"))
        .args(args)
        .output()
        .expect("run the camazotz binary")
}

fn capture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/bannerbin/capture.pcap")
}

/// `name` separa o arquivo de cada teste: eles rodam em paralelo no mesmo processo.
fn infer(name: &str) -> (PathBuf, Value) {
    let spec = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("bannerbin-{name}-{}.json", std::process::id()));
    let output = run(&["infer", capture().to_str().unwrap(), "-o", spec.to_str().unwrap()]);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let json = serde_json::from_slice(&std::fs::read(&spec).expect("read the spec")).expect("valid JSON");
    (spec, json)
}

fn message_with_opcode(spec: &Value, direction: &str, value: u64) -> Value {
    spec["messages"]
        .as_array()
        .expect("messages")
        .iter()
        .find(|message| message["direction"] == direction && message["opcode"]["value"] == value)
        .unwrap_or_else(|| panic!("no {direction} type with opcode {value:#x}"))
        .clone()
}

fn is_initiative(message: &Value) -> bool {
    !message.get("initiative").is_none_or(Value::is_null)
}

#[test]
fn given_requests_sent_in_bursts_when_inferring_then_the_responses_are_not_initiative() {
    let (_, spec) = infer("bursts");
    for value in [LEVEL_RESPONSE, READ_RESPONSE] {
        let message = message_with_opcode(&spec, "device_to_client", value);
        assert!(!is_initiative(&message), "{value:#x} answers requests: {message}");
    }
}

#[test]
fn given_a_greeting_and_a_periodic_report_when_inferring_then_both_are_initiative() {
    let (_, spec) = infer("initiative");
    for value in [GREETING, REPORT] {
        let message = message_with_opcode(&spec, "device_to_client", value);
        assert!(is_initiative(&message), "{value:#x} is spontaneous: {message}");
    }
}

#[test]
fn given_the_bannerbin_corpus_when_measuring_then_request_response_exchanges_are_paired() {
    let (spec, _) = infer("fidelity");
    let output = run(&[
        "fidelity",
        "--spec",
        spec.to_str().unwrap(),
        capture().to_str().unwrap(),
        "--json",
    ]);
    let report: Value = serde_json::from_slice(&output.stdout).expect("JSON report");
    let exchanges = report["exchanges"].as_u64().expect("exchanges");
    let unpaired = report["unpaired"].as_u64().expect("unpaired");
    assert!(
        exchanges > 0 && unpaired * 2 < exchanges,
        "{exchanges} exchanges, {unpaired} unpaired"
    );
}
