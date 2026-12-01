//! Ponta a ponta sobre o corpus sintético `httpchunked` (serviço HTTP genérico com respostas de tamanho declarado, em
//! pedaços e sem corpo): a inferência declara o enquadramento nos dois sentidos e o replay devolve cada resposta
//! gravada inteira.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::Value;

const CORPUS: &str = "../../corpus";
const PROTOCOL: &str = "httpchunked";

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
        .join("httpchunked-e2e")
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
        .arg(corpus_dir().join("scripts/generate_httpchunked.py"))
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
fn given_the_corpus_when_inferring_then_the_device_direction_declares_both_body_headers() {
    let spec = infer();
    let json: Value = serde_json::from_slice(&std::fs::read(&spec).expect("read the spec")).expect("spec JSON");
    for direction in ["to_device", "from_device"] {
        let framing = &json["framing"][direction];
        assert_eq!(framing["kind"], "header_block", "{direction}: {framing}");
        assert_eq!(framing["length_header"], "Content-Length", "{direction}: {framing}");
    }
    assert_eq!(json["framing"]["from_device"]["transfer_header"], "Transfer-Encoding");
    assert!(json["framing"]["to_device"]["transfer_header"].is_null());
}

#[test]
fn given_the_corpus_when_replaying_then_every_response_is_whole_and_equal_to_the_recorded_one() {
    let (_, json) = fidelity(&infer(), &[]);
    assert_eq!(json["exchanges"], 80);
    for level in ["n0", "n1", "n2"] {
        let total = &json["total"][level];
        assert_eq!(total["applicable"], 80, "{level}: {total}");
        assert_eq!(total["passed"], 80, "{level}: {total}");
    }
    assert_eq!(json["request_keyed"]["total"]["passed"], 80);
}
