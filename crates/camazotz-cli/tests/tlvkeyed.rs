//! Ponta a ponta sobre o corpus sintético `tlvkeyed`: três tipos de pedido dividem a tag externa e só a tag de segundo
//! nível os separa. O gerador confere com o gabarito, a inferência dá uma chave a cada tipo e o simulador responde ao
//! tipo certo.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::Value;

const PROTOCOL: &str = "tlvkeyed";

fn corpus_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus")
}

fn capture() -> PathBuf {
    corpus_dir().join(PROTOCOL).join("capture.pcap")
}

/// Diretório próprio de cada chamada, para um teste não ler o `spec.json` que outro está escrevendo.
fn workdir(name: &str) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let unique = format!("{}-{}-{name}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("tlvkeyed-e2e").join(unique);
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

fn inferred_spec(name: &str) -> (PathBuf, Value) {
    let spec = workdir(name).join("spec.json");
    let output = camazotz(&["infer", text(&capture()), "-o", text(&spec)]);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let value = serde_json::from_slice(&std::fs::read(&spec).expect("read the spec")).expect("spec is JSON");
    (spec, value)
}

#[test]
fn given_the_committed_corpus_when_checking_then_it_matches_its_ground_truth() {
    let output = Command::new("python3")
        .arg(corpus_dir().join("scripts/generate_tlvkeyed.py"))
        .arg("--check")
        .output()
        .expect("run python3 on the corpus generator");
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn given_three_request_types_under_one_outer_tag_when_inferring_then_each_gets_its_own_second_level_key() {
    let (_, spec) = inferred_spec("keys");
    let keys = spec["tlv_keys"].as_array().expect("tlv_keys");
    let mut paths: Vec<&str> = keys.iter().map(|key| key["path"].as_str().expect("path")).collect();
    paths.sort_unstable();
    assert_eq!(paths, ["/30/a0", "/30/a1", "/30/a3"]);
    assert!(keys.iter().all(|key| key["value"].is_null()), "{keys:?}");
}

#[test]
fn given_the_corpus_when_measuring_fidelity_then_n1_and_request_keyed_reach_90_percent() {
    let (spec, _) = inferred_spec("fidelity");
    let output = camazotz(&["fidelity", "--spec", text(&spec), text(&capture()), "--json"]);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let json: Value = serde_json::from_slice(&output.stdout).expect("the report is JSON");
    let share = |value: &Value| {
        (
            value["passed"].as_u64().expect("passed"),
            value["applicable"].as_u64().expect("applicable"),
        )
    };
    let (passed, applicable) = share(&json["request_keyed"]["total"]);
    assert!(applicable >= 100, "{applicable}");
    assert!(
        passed * 100 >= applicable * 90,
        "request_keyed is {passed}/{applicable}"
    );
    let (passed, applicable) = share(&json["total"]["n1"]);
    assert!(applicable >= 100, "{applicable}");
    assert!(passed * 100 >= applicable * 90, "N1 is {passed}/{applicable}");
}

/// Grava a spec inferida com `tlv_keys` trocado e mede a fidelidade com ela.
fn fidelity_with_keys(name: &str, keys: Value) -> Output {
    let (_, mut spec) = inferred_spec(name);
    spec["tlv_keys"] = keys;
    let path = workdir(name).join("edited.json");
    std::fs::write(&path, serde_json::to_vec(&spec).expect("serialize")).expect("write the edited spec");
    camazotz(&["fidelity", "--spec", text(&path), text(&capture())])
}

#[test]
fn given_a_key_on_a_path_that_is_not_a_node_when_loading_then_the_spec_is_refused() {
    let output = fidelity_with_keys(
        "bad-path",
        serde_json::json!([{"message": "to_device.t01", "path": "/30/ff"}]),
    );
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("tlv key"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn given_a_key_value_that_is_not_hex_when_loading_then_the_spec_is_refused() {
    let output = fidelity_with_keys(
        "bad-value",
        serde_json::json!([{"message": "to_device.t01", "path": "/30/a1", "value": "zz"}]),
    );
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("hexadecimal"));
}

#[test]
fn given_a_spec_without_keys_when_loading_then_it_still_loads() {
    let output = fidelity_with_keys("no-keys", serde_json::json!([]));
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
}
