//! Corpus `xorlen`: prefixo de tamanho de 4 bytes e JSON cifrado por XOR autokey. A inferência diz que o corpo é
//! cifrado e o simulador responde os pedidos gravados.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;

/// Total de trocas do corpus: 14 com resposta gravada (medidas) e 34 sem resposta gravada nem simulada (declaradas).
/// O N1 medido é 100% sobre as 14; o piso de 90% só vale porque as trocas sem par ficam fora do denominador e
/// declaradas, e as sem tipo contam como falha.
const EXCHANGES: u64 = 48;
/// Piso do N1 medido (100% hoje).
const N1_FLOOR_PERCENT: f64 = 90.0;

fn capture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/xorlen/capture.pcap")
}

/// Um diretório por teste: os testes rodam em paralelo no mesmo processo e cada um grava o seu `spec.json`.
fn workdir(test: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("xorlen-e2e")
        .join(std::process::id().to_string())
        .join(test);
    std::fs::create_dir_all(&dir).expect("create the test work directory");
    dir
}

fn camazotz(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_camazotz"))
        .args(args)
        .output()
        .expect("run the camazotz binary")
}

fn infer(test: &str) -> (PathBuf, String) {
    let spec = workdir(test).join("spec.json");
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
    let (_, summary) = infer("summary");
    assert!(summary.contains("encrypted or compressed"), "{summary}");
    assert!(!summary.contains("(0 high-entropy span(s))"), "{summary}");
}

#[test]
fn given_the_xorlen_capture_when_measuring_fidelity_then_every_exchange_is_measured_or_declared() {
    let (spec, _) = infer("fidelity");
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
    let n1 = json["total"]["n1"]["percent"].as_f64().expect("N1 is measured");
    assert!(n1 >= N1_FLOOR_PERCENT, "N1 is {n1:.1}%: {json}");
    assert_eq!(unclassified, 0, "every request is explained by a message type: {json}");
    assert!(
        unpaired > 0,
        "exchanges with no response on either side are declared: {json}"
    );
    assert_eq!(
        applicable + unpaired,
        EXCHANGES,
        "every exchange is measured or declared: {json}"
    );
}
