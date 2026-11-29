//! Ponta a ponta sobre o corpus `textrpc-real`: gravação do relay de uma sessão só, com cabeçalho de largura variável,
//! respostas grandes partidas em blocos de leitura e um handshake que aparece uma vez.
//!
//! O primeiro teste só mede e registra (a linha de base da v0.1.2); as metas ficam em testes `#[ignore]` que a
//! consolidação liga quando as outras unidades entrarem.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

const RECORDING: &str = "../../corpus/textrpc-real/single-session.cmzrelay";
/// Recursos distintos pedidos na sessão, sem o handshake.
const RESOURCES: usize = 19;
/// O handshake é um caminho próprio, visto uma vez por sessão.
const HANDSHAKE: usize = 1;
const TARGET_COVERAGE_PERCENT: f64 = 95.0;

fn recording() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(RECORDING)
}

fn workdir(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("textrpc-real-e2e")
        .join(name);
    std::fs::create_dir_all(&dir).expect("create the test work directory");
    dir
}

fn text(path: &Path) -> &str {
    path.to_str().expect("test paths are UTF-8")
}

fn camazotz(args: &[&str]) -> std::process::Output {
    let output = Command::new(env!("CARGO_BIN_EXE_camazotz"))
        .args(args)
        .output()
        .expect("run the camazotz binary");
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    output
}

/// O que a inferência e a cobertura dizem sobre a sessão única.
struct Measured {
    /// Linha de enquadramento do sentido pedido (servidor→dispositivo: `client to device`).
    framing_to_device: String,
    framing_from_device: String,
    request_types: usize,
    response_types: usize,
    coverage_percent: f64,
}

fn framing_line(summary: &str, label: &str) -> String {
    let prefix = format!("Framing ({label}):");
    summary
        .lines()
        .find(|line| line.starts_with(&prefix))
        .unwrap_or("no framing detected")
        .to_string()
}

fn measure(name: &str) -> Measured {
    let dir = workdir(name);
    let spec_path = dir.join("spec.json");
    let inferred = camazotz(&["infer", text(&recording()), "-o", text(&spec_path)]);
    let summary = String::from_utf8_lossy(&inferred.stdout).into_owned();
    let spec: Value = serde_json::from_slice(&std::fs::read(&spec_path).expect("read the spec")).expect("JSON spec");
    let messages = spec["messages"].as_array().expect("messages");
    let request_types = messages.iter().filter(|m| m["role"] == "request").count();

    let coverage = camazotz(&["coverage", "--spec", text(&spec_path), text(&recording()), "--json"]);
    let report: Value = serde_json::from_slice(&coverage.stdout).expect("JSON report");
    Measured {
        framing_to_device: framing_line(&summary, "client to device"),
        framing_from_device: framing_line(&summary, "device to client"),
        request_types,
        response_types: messages.len() - request_types,
        coverage_percent: report["explained_percent"].as_f64().expect("a percentage"),
    }
}

#[test]
fn baseline_is_recorded_for_the_single_session_recording() {
    let measured = measure("baseline");
    eprintln!("textrpc-real baseline (single session)");
    eprintln!("  server to device: {}", measured.framing_to_device);
    eprintln!("  device to server: {}", measured.framing_from_device);
    eprintln!(
        "  types: {} request, {} response (expected {} resources + {} handshake)",
        measured.request_types, measured.response_types, RESOURCES, HANDSHAKE
    );
    eprintln!("  coverage: {:.1}%", measured.coverage_percent);
    assert!(measured.coverage_percent.is_finite(), "coverage was not measured");
}

fn assert_delimiter_pair(line: &str) {
    assert!(
        line.contains("0x01") && line.contains("0x04"),
        "the framing is not the 0x01..0x04 pair: {line}"
    );
}

#[test]
#[ignore = "baseline v0.1.2; a consolidação liga"]
fn framing_is_the_delimiter_pair_in_both_directions() {
    let measured = measure("framing");
    assert_delimiter_pair(&measured.framing_to_device);
    assert_delimiter_pair(&measured.framing_from_device);
}

#[test]
#[ignore = "baseline v0.1.2; a consolidação liga"]
fn types_are_the_real_resources_plus_the_handshake() {
    let measured = measure("types");
    let expected = RESOURCES + HANDSHAKE;
    assert_eq!(
        measured.request_types, expected,
        "one request type per resource and the handshake"
    );
    assert_eq!(
        measured.response_types, expected,
        "one response type per resource and the handshake"
    );
}

#[test]
#[ignore = "baseline v0.1.2; a consolidação liga"]
fn coverage_of_the_recording_by_its_own_spec_reaches_the_target() {
    let measured = measure("coverage");
    assert!(
        measured.coverage_percent >= TARGET_COVERAGE_PERCENT,
        "only {:.1}% of the messages are explained",
        measured.coverage_percent
    );
}

#[test]
fn recording_has_the_resources_the_corpus_promises() {
    // Confere o arquivo, não a inferência: 19 recursos mais o handshake, cada um com o caminho entre separadores.
    let data = std::fs::read(recording()).expect("read the recording");
    let mut requests = Vec::new();
    let mut at = 10;
    while at + 21 <= data.len() {
        let size = u32::from_be_bytes(data[at + 17..at + 21].try_into().expect("four bytes")) as usize;
        // Direção 0 é servidor→dispositivo: os blocos concatenados reproduzem o fluxo de pedidos.
        if data[at + 16] == 0 {
            requests.extend_from_slice(&data[at + 21..at + 21 + size]);
        }
        at += 21 + size;
    }
    let paths: BTreeSet<String> = requests
        .split(|byte| *byte == 0x04)
        .filter(|message| !message.is_empty())
        .map(|message| {
            let token = message.split(|byte| *byte == 0).nth(3).expect("path token");
            String::from_utf8_lossy(token).into_owned()
        })
        .collect();
    assert_eq!(paths.len(), RESOURCES + HANDSHAKE, "{paths:?}");
}
