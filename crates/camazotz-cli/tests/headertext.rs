//! Ponta a ponta sobre o corpus sintético `headertext` (texto com bloco de cabeçalhos e corpo de tamanho declarado): o
//! gerador é determinístico, a inferência declara o enquadramento e o simulador responde cada pedido.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::Value;

const CORPUS: &str = "../../corpus";
const PROTOCOL: &str = "headertext";

fn corpus_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(CORPUS)
}

fn capture() -> PathBuf {
    corpus_dir().join(PROTOCOL).join("capture.pcap")
}

/// Diretório próprio de cada chamada (processo e contador): o `CARGO_TARGET_TMPDIR` pode ser compartilhado com outras
/// execuções, e um caminho fixo deixaria um teste ler o `spec.json` que outro está escrevendo.
fn workdir(name: &str) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let unique = format!("{}-{}-{name}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("headertext-e2e")
        .join(unique);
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

fn generator(args: &[&str]) -> Output {
    Command::new("python3")
        .arg(corpus_dir().join("scripts/generate_headertext.py"))
        .args(args)
        .output()
        .expect("run python3 on the corpus generator")
}

fn infer() -> PathBuf {
    let spec = workdir("infer").join("spec.json");
    let output = camazotz(&["infer", text(&capture()), "-o", text(&spec)]);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    spec
}

fn fidelity(spec: &Path, extra: &[&str]) -> (Output, Value) {
    let capture = capture();
    let mut args = vec!["fidelity", "--spec", text(spec), text(&capture), "--json"];
    args.extend_from_slice(extra);
    let output = camazotz(&args);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let json = serde_json::from_slice(&output.stdout).expect("the report is JSON");
    (output, json)
}

#[test]
fn given_the_committed_corpus_when_checking_then_it_matches_its_ground_truth() {
    let output = generator(&["--check"]);
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn given_the_generator_when_run_twice_then_the_capture_is_the_committed_one() {
    for run in ["first", "second"] {
        let out = workdir(run);
        let output = generator(&["--out", text(&out)]);
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        for name in ["capture.pcap", "truth.json"] {
            let generated = std::fs::read(out.join(PROTOCOL).join(name)).expect("read the generated file");
            let committed = std::fs::read(corpus_dir().join(PROTOCOL).join(name)).expect("read the committed file");
            assert!(generated == committed, "{run} run: {name} differs from the corpus");
        }
    }
}

#[test]
fn given_the_corpus_when_measuring_fidelity_then_the_report_carries_request_keyed() {
    let spec = infer();
    let (_, json) = fidelity(&spec, &[]);
    let keyed = &json["request_keyed"];
    assert!(keyed["total"]["applicable"].as_u64().unwrap_or(0) > 0, "{keyed}");
    assert!(keyed["total"]["percent"].is_number(), "{keyed}");
    assert!(!keyed["by_type"].as_array().expect("by_type").is_empty());

    let markdown = camazotz(&["fidelity", "--spec", text(&spec), text(&capture())]);
    assert!(markdown.status.success());
    assert!(String::from_utf8_lossy(&markdown.stdout).contains("request_keyed"));
}

#[test]
fn given_a_shuffle_seed_when_measuring_fidelity_then_the_report_records_it() {
    let spec = infer();
    let (_, json) = fidelity(&spec, &["--shuffle=7"]);
    assert_eq!(json["request_keyed"]["seed"], 7);
    let (_, again) = fidelity(&spec, &["--shuffle=7"]);
    assert_eq!(json["request_keyed"], again["request_keyed"]);
}

#[test]
fn given_a_baseline_of_the_same_run_when_measuring_then_request_keyed_shows_no_drop() {
    let spec = infer();
    let (_, json) = fidelity(&spec, &[]);
    let baseline = workdir("baseline").join("baseline.json");
    std::fs::write(&baseline, serde_json::to_vec(&json).expect("serialize")).expect("write the baseline");
    let (_, again) = fidelity(&spec, &["--baseline", text(&baseline)]);
    assert_eq!(again["comparison"]["regressions"], 0);
}

#[test]
fn given_the_corpus_when_measuring_fidelity_then_request_keyed_reaches_95_percent() {
    let (_, json) = fidelity(&infer(), &[]);
    let percent = json["request_keyed"]["total"]["percent"].as_f64().expect("measured");
    assert!(percent >= 95.0, "request_keyed is {percent:.1}%");
}

#[test]
fn given_the_corpus_when_inferring_then_both_directions_declare_the_header_block() {
    let spec = infer();
    let json: Value = serde_json::from_slice(&std::fs::read(&spec).expect("read the spec")).expect("spec JSON");
    for direction in ["to_device", "from_device"] {
        let framing = &json["framing"][direction];
        assert_eq!(framing["kind"], "header_block", "{direction}: {framing}");
        assert_eq!(framing["length_header"], "Body-Length", "{direction}: {framing}");
    }
}

#[test]
fn given_the_corpus_when_measuring_fidelity_then_every_exchange_is_answered_and_framed() {
    let (_, json) = fidelity(&infer(), &[]);
    let exchanges = json["exchanges"].as_u64().expect("exchange count");
    assert!(exchanges >= 60, "{exchanges} exchanges");
    let n1 = &json["total"]["n1"];
    assert_eq!(n1["applicable"], n1["passed"], "{n1}");
}
