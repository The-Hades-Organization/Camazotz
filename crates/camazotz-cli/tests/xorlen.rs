//! Corpus `xorlen`: prefixo de tamanho de 4 bytes e JSON cifrado por XOR autokey. A inferência diz que o corpo é
//! cifrado e o simulador responde os pedidos gravados.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;

/// Piso do N1 sobre a própria gravação. Medido: 79,2% (38 de 48). O que falta são pedidos de comandos que a inferência
/// de tipos funde ou perde sobre o texto cifrado; o piso sobe quando ela melhorar.
const N1_FLOOR_PERCENT: f64 = 75.0;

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
fn given_the_xorlen_capture_when_measuring_fidelity_then_the_n1_floor_holds() {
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
    let n1 = json["total"]["n1"]["percent"].as_f64().expect("N1 measured");
    assert!(n1 >= N1_FLOOR_PERCENT, "N1 is {n1:.1}%");
}
