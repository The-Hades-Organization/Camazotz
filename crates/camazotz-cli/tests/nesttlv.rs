//! Ponta a ponta sobre o corpus sintético `nesttlv` (blocos TLV aninhados e tabela de registros): o gerador confere com
//! o gabarito, a inferência acha as folhas e as classes, e o `fidelity` mede o simulador contra a gravação.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::Value;

const PROTOCOL: &str = "nesttlv";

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
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("nesttlv-e2e").join(unique);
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

fn infer() -> Value {
    let spec = workdir("infer").join("spec.json");
    let output = camazotz(&["infer", text(&capture()), "-o", text(&spec)]);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    serde_json::from_slice(&std::fs::read(&spec).expect("read the spec")).expect("spec is JSON")
}

fn truth() -> Value {
    let raw = std::fs::read(corpus_dir().join(PROTOCOL).join("truth.json")).expect("read the truth");
    serde_json::from_slice(&raw).expect("truth is JSON")
}

#[test]
fn given_the_committed_corpus_when_checking_then_it_matches_its_ground_truth() {
    let output = Command::new("python3")
        .arg(corpus_dir().join("scripts/generate_nesttlv.py"))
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

/// As folhas (caminho e classe) de uma estrutura TLV da spec inferida.
fn inferred_leaves(spec: &Value, message: &str) -> Vec<(String, String)> {
    spec["structures"]
        .as_array()
        .expect("structures")
        .iter()
        .filter(|structure| structure["message"] == message && structure["kind"] == "tlv")
        .flat_map(|structure| structure["nodes"].as_array().expect("nodes").iter())
        .filter(|node| node["constructed"] != true)
        .map(|node| {
            (
                node["path"].as_str().expect("path").to_owned(),
                node["class"].as_str().unwrap_or("").to_owned(),
            )
        })
        .collect()
}

#[test]
fn given_the_corpus_when_inferring_then_most_true_leaves_are_found_with_their_class() {
    let spec = infer();
    let truth = truth();
    let (mut total, mut found) = (0, 0);
    for (kind, message) in [
        ("request.get", "to_device.t01"),
        ("response.get", "from_device.op_0x30"),
    ] {
        let inferred = inferred_leaves(&spec, message);
        for leaf in truth["structures"][kind]["leaves"].as_array().expect("leaves") {
            total += 1;
            let path = leaf["path"].as_str().expect("path");
            let class = leaf["class"].as_str().expect("class");
            if inferred.iter().any(|(p, c)| p == path && c == class) {
                found += 1;
            } else {
                eprintln!("missing {kind} {path} {class}; inferred {inferred:?}");
            }
        }
    }
    assert!(total >= 12, "{total}");
    assert!(found * 100 >= total * 90, "{found} of {total} leaves found");
}

#[test]
fn given_the_corpus_when_inferring_then_the_table_is_a_records_structure_of_the_true_width() {
    let spec = infer();
    let truth = truth();
    let width = truth["structures"]["response.table"]["record_width"]
        .as_u64()
        .expect("width");
    let records = spec["structures"]
        .as_array()
        .expect("structures")
        .iter()
        .find(|structure| structure["kind"] == "records")
        .expect("a records structure");
    let record_width: u64 = records["record"]
        .as_array()
        .expect("record")
        .iter()
        .map(|field| field["width"].as_u64().expect("width"))
        .sum();
    assert_eq!(record_width, width);
}

#[test]
fn given_the_corpus_when_measuring_fidelity_then_every_level_and_request_keyed_reach_95_percent() {
    let spec = workdir("fidelity").join("spec.json");
    let inferred = camazotz(&["infer", text(&capture()), "-o", text(&spec)]);
    assert!(
        inferred.status.success(),
        "{}",
        String::from_utf8_lossy(&inferred.stderr)
    );
    let output = camazotz(&[
        "fidelity",
        "--spec",
        text(&spec),
        text(&capture()),
        "--json",
        "--min-percent",
        "95",
    ]);
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let json: Value = serde_json::from_slice(&output.stdout).expect("the report is JSON");
    let keyed = &json["request_keyed"]["total"];
    let share = |value: &Value, key: &str| value[key].as_u64().expect(key);
    let (passed, applicable) = (share(keyed, "passed"), share(keyed, "applicable"));
    assert!(applicable >= 100, "{keyed}");
    assert!(
        passed * 100 >= applicable * 95,
        "request_keyed is {passed}/{applicable}"
    );
}

#[test]
fn given_specs_without_structures_when_read_and_written_back_then_the_bytes_are_the_same() {
    for protocol in ["dns", "modbus", "crcframe"] {
        let spec = workdir(protocol).join("spec.json");
        let capture = corpus_dir().join(protocol).join("capture.pcap");
        let output = camazotz(&["infer", text(&capture), "-o", text(&spec)]);
        assert!(
            output.status.success(),
            "{protocol}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let written = std::fs::read_to_string(&spec).expect("read the spec");
        assert!(!written.contains("\"structures\""), "{protocol} gained structures");
        let reread = camazotz_spec::Spec::from_json(&written).expect("the spec reads back");
        assert_eq!(
            reread.to_json().expect("the spec writes back").trim_end(),
            written.trim_end(),
            "{protocol}"
        );
    }
}
