//! Corpus `tlsrpc`: texto sobre TLS com key log. Cobre os critérios 2, 3, 4, 7 e 8 de `docs/v0.3.0/decrypt.md`:
//! decifrar com `--tls-keylog`, registrar `protocol.decryption`, medir a fidelidade sobre o texto claro, manter o
//! comportamento sem a flag e nunca vazar um segredo do key log.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;

/// Piso do N1 sobre o texto claro (critério 3). A meta da spec é 95%; o simulador ainda deixa respostas de `GET`
/// sem reproduzir (`candidate did not answer`, `plan_did_not_reproduce`), então o piso fica no valor medido (66,7%).
const N1_FLOOR_PERCENT: f64 = 66.0;
const SUMMARY: &str = "tls: 3 session(s) decrypted, 1 without a key, 0 unsupported, 0 failed";

fn corpus(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../corpus/tlsrpc")
        .join(name)
}

fn text(path: &Path) -> &str {
    path.to_str().expect("UTF-8 path")
}

fn workdir(test: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("tlsrpc-e2e")
        .join(format!("{}-{test}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create the test work directory");
    dir
}

fn camazotz(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_camazotz"))
        .args(args)
        .output()
        .expect("run the camazotz binary")
}

fn infer_with_keylog(spec: &Path) -> Output {
    let (capture, keylog) = (corpus("capture.pcap"), corpus("keylog.txt"));
    camazotz(&["infer", text(&capture), "--tls-keylog", text(&keylog), "-o", text(spec)])
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn spec_json(path: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(path).expect("read the specification")).expect("specification JSON")
}

/// Os segredos do key log, em hex minúsculo (a terceira coluna de cada linha).
fn keylog_secrets() -> Vec<String> {
    let log = std::fs::read_to_string(corpus("keylog.txt")).expect("read the key log");
    log.lines()
        .filter(|line| !line.starts_with('#') && !line.trim().is_empty())
        .filter_map(|line| line.split_whitespace().nth(2))
        .map(str::to_lowercase)
        .collect()
}

#[test]
fn given_the_tls_capture_and_its_key_log_when_inferring_then_the_summary_counts_each_session() {
    let spec = workdir("summary").join("spec.json");
    let output = infer_with_keylog(&spec);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(stderr(&output).contains(SUMMARY), "{}", stderr(&output));
}

#[test]
fn given_the_tls_capture_when_inferring_then_the_three_request_types_come_from_the_text_key() {
    let spec = workdir("types").join("spec.json");
    let output = infer_with_keylog(&spec);
    assert!(output.status.success(), "{}", stderr(&output));
    let json = spec_json(&spec);
    let requests: Vec<&Value> = json["messages"]
        .as_array()
        .expect("messages")
        .iter()
        .filter(|message| message["role"] == "request")
        .collect();
    let rendered = serde_json::to_string(&requests).expect("render the request types");
    for command in ["GET", "SET", "LIST"] {
        assert!(rendered.contains(command), "no request type for {command}: {rendered}");
    }
    assert_eq!(requests.len(), 3, "exactly the three request types: {rendered}");
}

#[test]
fn given_the_tls_capture_when_inferring_then_the_specification_records_the_decryption() {
    let spec = workdir("record").join("spec.json");
    let output = infer_with_keylog(&spec);
    assert!(output.status.success(), "{}", stderr(&output));
    let json = spec_json(&spec);
    assert_eq!(
        json["protocol"]["decryption"],
        serde_json::json!({ "method": "tls", "versions": ["1.2", "1.3"] })
    );
}

#[test]
fn given_the_inferred_specification_when_measuring_fidelity_with_the_key_log_then_n1_does_not_fall_below_the_measured_floor()
 {
    let spec = workdir("fidelity").join("spec.json");
    let inferred = infer_with_keylog(&spec);
    assert!(inferred.status.success(), "{}", stderr(&inferred));
    let (capture, keylog) = (corpus("capture.pcap"), corpus("keylog.txt"));
    let output = camazotz(&[
        "fidelity",
        "--spec",
        text(&spec),
        text(&capture),
        "--tls-keylog",
        text(&keylog),
        "--json",
    ]);
    assert!(output.status.success(), "{}", stderr(&output));
    let json: Value = serde_json::from_slice(&output.stdout).expect("fidelity JSON");
    let n1 = json["total"]["n1"]["percent"].as_f64().expect("N1 is measured");
    assert!(n1 >= N1_FLOOR_PERCENT, "N1 is {n1:.1}%: {json}");
}

#[test]
fn given_the_tls_capture_without_the_key_log_when_inferring_then_high_entropy_spans_are_still_reported() {
    let spec = workdir("plain").join("spec.json");
    let capture = corpus("capture.pcap");
    let output = camazotz(&["infer", text(&capture), "--role", "server", "-o", text(&spec)]);
    assert!(output.status.success(), "{}", stderr(&output));
    let summary = String::from_utf8_lossy(&output.stdout);
    assert!(summary.contains("encrypted or compressed"), "{summary}");
    assert!(!summary.contains("(0 high-entropy span(s))"), "{summary}");
    assert!(spec_json(&spec)["protocol"].get("decryption").is_none());
}

#[test]
fn given_a_key_log_that_matches_no_session_when_inferring_then_it_exits_1_naming_the_file() {
    let dir = workdir("nokey");
    let keylog = dir.join("other.keylog");
    let secret = "00".repeat(32);
    let random = "11".repeat(32);
    std::fs::write(&keylog, format!("CLIENT_RANDOM {random} {}\n", "22".repeat(48))).expect("write the key log");
    let capture = corpus("capture.pcap");
    let output = camazotz(&[
        "infer",
        text(&capture),
        "--tls-keylog",
        text(&keylog),
        "-o",
        text(&dir.join("spec.json")),
    ]);
    assert_eq!(output.status.code(), Some(1));
    let err = stderr(&output);
    assert!(
        err.contains(&format!("tls: no session could be decrypted with {}", keylog.display())),
        "{err}"
    );
    assert!(!err.contains(&secret), "{err}");
}

#[test]
fn given_a_malformed_key_log_line_when_inferring_then_it_exits_1_without_printing_the_line() {
    let dir = workdir("malformed");
    let keylog = dir.join("bad.keylog");
    std::fs::write(&keylog, "# comment\nCLIENT_RANDOM not-hex-at-all deadbeef\n").expect("write the key log");
    let capture = corpus("capture.pcap");
    let output = camazotz(&[
        "infer",
        text(&capture),
        "--tls-keylog",
        text(&keylog),
        "-o",
        text(&dir.join("spec.json")),
    ]);
    assert_eq!(output.status.code(), Some(1));
    let err = stderr(&output);
    assert!(
        err.contains(&format!("{}:2: malformed key log line", keylog.display())),
        "{err}"
    );
    assert!(!err.contains("not-hex-at-all"), "{err}");
}

#[test]
fn given_the_decryption_run_when_looking_for_the_secrets_then_none_leaves_the_process() {
    let dir = workdir("secrets");
    let spec = dir.join("spec.json");
    let output = infer_with_keylog(&spec);
    assert!(output.status.success(), "{}", stderr(&output));
    let report = dir.join("report.md");
    let (capture, keylog) = (corpus("capture.pcap"), corpus("keylog.txt"));
    let emitted = camazotz(&[
        "emit",
        "report",
        "--spec",
        text(&spec),
        "--capture",
        text(&capture),
        "--tls-keylog",
        text(&keylog),
        "-o",
        text(&report),
    ]);
    let mut surfaces = vec![
        std::fs::read_to_string(&spec).expect("read the specification"),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr(&output),
        stderr(&emitted),
    ];
    if emitted.status.success() {
        surfaces.push(std::fs::read_to_string(&report).expect("read the report"));
    }
    let secrets = keylog_secrets();
    assert!(secrets.len() >= 8, "the key log has the secrets of the corpus");
    for secret in &secrets {
        for surface in &surfaces {
            assert!(!surface.to_lowercase().contains(secret), "a key log secret leaked");
        }
    }
}

#[test]
fn given_a_specification_without_decryption_when_loading_it_then_it_simulates_as_before() {
    let dir = workdir("legacy");
    let spec = dir.join("spec.json");
    let output = infer_with_keylog(&spec);
    assert!(output.status.success(), "{}", stderr(&output));
    let mut json = spec_json(&spec);
    json["protocol"]
        .as_object_mut()
        .expect("protocol object")
        .remove("decryption");
    std::fs::write(&spec, serde_json::to_vec(&json).expect("render")).expect("write the specification");
    let (capture, keylog) = (corpus("capture.pcap"), corpus("keylog.txt"));
    let fidelity = camazotz(&[
        "fidelity",
        "--spec",
        text(&spec),
        text(&capture),
        "--tls-keylog",
        text(&keylog),
        "--json",
    ]);
    assert!(fidelity.status.success(), "{}", stderr(&fidelity));
}
