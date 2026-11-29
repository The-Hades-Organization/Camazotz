//! `camazotz fidelity` ponta a ponta sobre o corpus: o relatório em JSON, o piso de cada nível medido e o `--baseline`.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::Value;

/// Piso do N1 (resposta idêntica ou equivalente) por protocolo, sobre a própria gravação.
const N1_FLOOR_PERCENT: f64 = 90.0;
/// A sessão única do `textrpc-real` mede 57,8% hoje: parte das respostas gravadas é tipada como mensagem espontânea
/// pela inferência, então a troca fica sem resposta gravada. O piso fixa o que existe para a medida não regredir; ele
/// sobe quando a inferência melhorar.
const TEXTRPC_REAL_N1_FLOOR_PERCENT: f64 = 50.0;

fn corpus(protocol: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../corpus")
        .join(protocol);
    ["capture.pcap", "single-session.cmzrelay"]
        .into_iter()
        .map(|name| dir.join(name))
        .find(|path| path.exists())
        .unwrap_or_else(|| panic!("no capture in the {protocol} corpus"))
}

/// Diretório próprio de cada chamada (processo e contador): o `CARGO_TARGET_TMPDIR` pode ser compartilhado com outras
/// execuções, e um caminho fixo deixaria um teste ler o `spec.json` que outro está escrevendo.
fn workdir(name: &str) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let unique = format!("{}-{}-{name}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("fidelity-e2e").join(unique);
    std::fs::create_dir_all(&dir).expect("create the test work directory");
    dir
}

fn text(path: &Path) -> &str {
    path.to_str().expect("test paths are UTF-8")
}

fn camazotz(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_camazotz"))
        .args(args)
        .output()
        .expect("run the camazotz binary")
}

fn infer(protocol: &str) -> (PathBuf, PathBuf) {
    let capture = corpus(protocol);
    let spec = workdir(&format!("infer-{protocol}")).join("spec.json");
    let output = camazotz(&["infer", text(&capture), "-o", text(&spec)]);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    (spec, capture)
}

fn report(spec: &Path, capture: &Path, extra: &[&str]) -> (Output, Value) {
    let mut args = vec!["fidelity", "--spec", text(spec), text(capture), "--json"];
    args.extend_from_slice(extra);
    let output = camazotz(&args);
    let json = serde_json::from_slice(&output.stdout).unwrap_or(Value::Null);
    (output, json)
}

fn percent(report: &Value, level: &str) -> Option<f64> {
    report["total"][level]["percent"].as_f64()
}

fn assert_floor(protocol: &str, floor: f64) {
    let (spec, capture) = infer(protocol);
    let (output, json) = report(&spec, &capture, &[]);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert_eq!(json["mode"], "simulator");
    let n1 = percent(&json, "n1").unwrap_or_else(|| panic!("{protocol}: N1 was not measured"));
    assert!(n1 >= floor, "{protocol}: N1 is {n1:.1}%");
}

#[test]
fn modbus_reaches_the_n1_floor() {
    assert_floor("modbus", N1_FLOOR_PERCENT);
}

/// Com as confirmações pareadas, o `mqtt` tem 102 das 147 trocas medidas (N1 em ~50%, não 100%). As 45 sem resposta
/// gravada nem simulada saem do denominador e as 51 que nenhum tipo explica contam como falha: o relatório declara as
/// duas contagens e o N1 real, sem esconder trocas. As 51 sem resposta do simulador são trabalho do pareamento.
#[test]
fn mqtt_declares_the_exchanges_it_could_not_compare() {
    let (spec, capture) = infer("mqtt");
    let (output, json) = report(&spec, &capture, &[]);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let exchanges = json["exchanges"].as_u64().expect("exchanges is a number");
    let unpaired = json["unpaired"].as_u64().expect("unpaired is a number");
    let unclassified = json["unclassified"].as_u64().expect("unclassified is a number");
    let applicable = json["total"]["n1"]["applicable"]
        .as_u64()
        .expect("applicable is a number");
    let n1_percent = json["total"]["n1"]["percent"].as_f64().expect("n1 is measured");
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
        exchanges,
        "every exchange is either measured or declared: {json}"
    );
    assert!(
        n1_percent < N1_FLOOR_PERCENT,
        "N1 is not inflated by the exchanges left out: {json}"
    );
}

#[test]
fn crcframe_reaches_the_n1_floor() {
    assert_floor("crcframe", N1_FLOOR_PERCENT);
}

/// Dispositivo que fala primeiro: os pedidos são os do cliente, e a gravação tem o que reproduzir. N1 não é medido aqui
/// (a ligação de respostas depende de outras unidades); o que fica fixo é o papel de cada sentido e o ritmo do reporte.
#[test]
fn bannerbin_keeps_the_client_direction_as_the_request_direction() {
    let (spec, capture) = infer("bannerbin");
    let spec_json: Value = serde_json::from_slice(&std::fs::read(&spec).unwrap()).unwrap();
    let messages = spec_json["messages"].as_array().expect("messages");
    assert!(!messages.is_empty());
    for message in messages {
        let expected = if message["direction"] == "client_to_device" {
            "request"
        } else {
            "response"
        };
        assert_eq!(message["role"], expected, "{message}");
    }
    let (output, json) = report(&spec, &capture, &[]);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert_eq!(json["mode"], "simulator");
    let n4 = percent(&json, "n4").unwrap_or_else(|| panic!("bannerbin: N4 was not measured"));
    assert!(n4 >= 50.0, "bannerbin: N4 is {n4:.1}%");
}

#[test]
fn textrpc_real_keeps_its_n1_floor() {
    assert_floor("textrpc-real", TEXTRPC_REAL_N1_FLOOR_PERCENT);
}

#[test]
fn the_same_seed_repeats_the_measurement() {
    let (spec, capture) = infer("mqtt");
    let first = report(&spec, &capture, &["--seed", "7"]).1;
    let second = report(&spec, &capture, &["--seed", "7"]).1;
    assert_eq!(first, second);
}

#[test]
fn text_output_is_markdown_with_the_levels() {
    let (spec, capture) = infer("modbus");
    let output = camazotz(&["fidelity", "--spec", text(&spec), text(&capture)]);
    assert!(output.status.success());
    let out = String::from_utf8_lossy(&output.stdout);
    assert!(out.contains("N1"), "{out}");
}

#[test]
fn a_baseline_of_the_same_run_shows_no_drop() {
    let (spec, capture) = infer("modbus");
    let (_, json) = report(&spec, &capture, &[]);
    let baseline = workdir("baseline-same").join("baseline.json");
    std::fs::write(&baseline, serde_json::to_vec(&json).unwrap()).unwrap();
    let (output, again) = report(
        &spec,
        &capture,
        &["--baseline", text(&baseline), "--fail-on-regression"],
    );
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert_eq!(again["comparison"]["regressions"], 0);
}

#[test]
fn an_inflated_baseline_is_a_regression_with_exit_3() {
    let (spec, capture) = infer("modbus");
    let (_, mut json) = report(&spec, &capture, &[]);
    json["total"]["n1"]["percent"] = Value::from(101.0);
    let baseline = workdir("baseline-inflated").join("baseline.json");
    std::fs::write(&baseline, serde_json::to_vec(&json).unwrap()).unwrap();
    let (output, again) = report(
        &spec,
        &capture,
        &["--baseline", text(&baseline), "--fail-on-regression"],
    );
    assert_eq!(output.status.code(), Some(3));
    assert!(again["comparison"]["regressions"].as_u64().unwrap() >= 1);
    // Sem a opção, a queda é só relatada.
    let (output, _) = report(&spec, &capture, &["--baseline", text(&baseline)]);
    assert!(output.status.success());
}

#[test]
fn min_percent_zero_always_passes() {
    let (spec, capture) = infer("modbus");
    let (output, _) = report(&spec, &capture, &["--min-percent", "0"]);
    assert!(output.status.success());
}
