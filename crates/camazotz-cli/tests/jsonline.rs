//! Ponta a ponta sobre o corpus sintético `jsonline` (JSON por linha): o gerador é determinístico, o tipo do pedido
//! é o método e o `fidelity` mede o simulador contra a gravação.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::Value;

const CORPUS: &str = "../../corpus";
const PROTOCOL: &str = "jsonline";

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
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("jsonline-e2e").join(unique);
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
        .arg(corpus_dir().join("scripts/generate_jsonline.py"))
        .args(args)
        .output()
        .expect("run python3 on the corpus generator")
}

fn infer() -> PathBuf {
    let spec = workdir("infer").join("spec.json");
    let output = camazotz(&["infer", text(&capture()), "--role", "server", "-o", text(&spec)]);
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
fn given_the_corpus_when_inferring_then_each_method_is_a_request_type() {
    let spec: Value = serde_json::from_slice(&std::fs::read(infer()).expect("read the spec")).expect("spec is JSON");
    let methods: Vec<&str> = spec["messages"]
        .as_array()
        .expect("messages")
        .iter()
        .filter(|message| message["role"] == "request")
        .filter_map(|message| message["type_key"]["value"].as_str())
        .collect();
    for method in [
        "get_status",
        "get_item",
        "set_item",
        "list_items",
        "sync_clock",
        "list_peers",
    ] {
        assert!(methods.contains(&method), "no request type for {method}: {methods:?}");
    }
    assert!(methods.len() >= 10, "{methods:?}");
}

#[test]
fn given_the_corpus_when_measuring_fidelity_then_the_simulator_answers_every_exchange() {
    let (_, json) = fidelity(&infer(), &[]);
    let n0 = &json["total"]["n0"];
    let applicable = n0["applicable"].as_u64().expect("applicable");
    let passed = n0["passed"].as_u64().expect("passed");
    assert!(applicable >= 60, "{n0}");
    assert!(passed * 100 >= applicable * 95, "N0 is {passed}/{applicable}");
}

/// Os `id` de pedido que a resposta de `id` declara responder (principal e adicionais).
fn answered_requests(spec: &Value, response: &str) -> Vec<String> {
    let message = spec["messages"]
        .as_array()
        .expect("messages")
        .iter()
        .find(|message| message["id"] == response)
        .expect("the response type exists");
    let mut ids: Vec<String> = message["responds_to"].as_str().into_iter().map(str::to_owned).collect();
    ids.extend(
        message["responds_to_also"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|id| id.as_str().map(str::to_owned)),
    );
    ids
}

#[test]
fn given_the_corpus_when_inferring_then_the_response_without_method_answers_every_request_type() {
    let spec: Value = serde_json::from_slice(&std::fs::read(infer()).expect("read the spec")).expect("spec is JSON");
    let mut requests: Vec<String> = spec["messages"]
        .as_array()
        .expect("messages")
        .iter()
        .filter(|message| message["role"] == "request")
        .filter_map(|message| message["id"].as_str().map(str::to_owned))
        .collect();
    let mut answered = answered_requests(&spec, "from_device.key_id");
    for method in [
        "get_status",
        "get_item",
        "set_item",
        "list_items",
        "sync_clock",
        "list_peers",
    ] {
        let id = format!("to_device.key_{method}");
        assert!(
            answered.contains(&id),
            "{id} is not among the requests answered: {answered:?}"
        );
    }
    // O pedido de método que o dispositivo não conhece também recebe a resposta de erro do mesmo tipo.
    answered.sort();
    requests.sort();
    assert_eq!(answered, requests);
}

#[test]
fn given_the_response_for_every_method_when_measuring_then_no_level_is_lost() {
    let (_, json) = fidelity(&infer(), &[]);
    for level in ["n0", "n1", "n2"] {
        let total = &json["total"][level];
        assert_eq!(total["passed"], total["applicable"], "{level} is {total}");
        assert!(
            total["applicable"].as_u64().expect("applicable") >= 60,
            "{level} is {total}"
        );
    }
    let keyed = &json["request_keyed"]["total"];
    let (applicable, passed) = (
        keyed["applicable"].as_u64().expect("applicable"),
        keyed["passed"].as_u64().expect("passed"),
    );
    assert!(
        applicable >= 60 && passed * 100 >= applicable * 95,
        "request_keyed is {passed}/{applicable}"
    );
}
