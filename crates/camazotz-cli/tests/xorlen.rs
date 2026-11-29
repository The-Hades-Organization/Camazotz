//! Corpus `xorlen`: prefixo de tamanho de 4 bytes e JSON cifrado por XOR autokey. A inferência diz que o corpo é
//! cifrado e o simulador responde os pedidos gravados.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;

/// Medido com a fidelidade honesta: 10 trocas sem tipo (falham em N0 e N1) e 38 sem resposta gravada nem simulada
/// (fora do denominador, declaradas). Antes de o relatório declarar as trocas sem par, elas contavam como acerto
/// (38 de 48, 79,2%); o piso de 75% só se sustentava por isso. O que falta é a inferência de tipos sobre o texto
/// cifrado e o pareamento das respostas, que não são desta unidade.
const EXCHANGES: u64 = 48;

fn capture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/xorlen/capture.pcap")
}

fn workdir() -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("xorlen-e2e")
        .join(std::process::id().to_string());
    std::fs::create_dir_all(&dir).expect("create the test work directory");
    dir
}

fn camazotz(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_camazotz"))
        .args(args)
        .output()
        .expect("run the camazotz binary")
}

fn infer() -> (PathBuf, String) {
    let spec = workdir().join("spec.json");
    let capture = capture();
    let output = camazotz(&[
        "infer",
        capture.to_str().expect("UTF-8 path"),
        "--role",
        "server",
        "-o",
        spec.to_str().expect("UTF-8 path"),
    ]);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    (spec, String::from_utf8_lossy(&output.stdout).into_owned())
}

#[test]
fn given_the_xorlen_capture_when_inferring_then_the_summary_reports_an_encrypted_body() {
    let (_, summary) = infer();
    assert!(summary.contains("encrypted or compressed"), "{summary}");
    assert!(!summary.contains("(0 high-entropy span(s))"), "{summary}");
}

#[test]
fn given_the_xorlen_capture_when_measuring_fidelity_then_every_exchange_is_measured_or_declared() {
    let (spec, _) = infer();
    let capture = capture();
    let output = camazotz(&[
        "fidelity",
        "--spec",
        spec.to_str().expect("UTF-8 path"),
        capture.to_str().expect("UTF-8 path"),
        "--json",
    ]);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let json: Value = serde_json::from_slice(&output.stdout).expect("fidelity JSON");
    assert_eq!(json["exchanges"].as_u64(), Some(EXCHANGES), "{json}");
    let unpaired = json["unpaired"].as_u64().expect("unpaired is a number");
    let unclassified = json["unclassified"].as_u64().expect("unclassified is a number");
    let applicable = json["total"]["n1"]["applicable"]
        .as_u64()
        .expect("applicable is a number");
    assert!(
        unpaired > 0,
        "exchanges with no response on either side are declared: {json}"
    );
    assert!(
        unclassified > 0,
        "exchanges no message type explains are declared: {json}"
    );
    assert_eq!(
        applicable + unpaired,
        EXCHANGES,
        "every exchange is measured or declared: {json}"
    );
}
