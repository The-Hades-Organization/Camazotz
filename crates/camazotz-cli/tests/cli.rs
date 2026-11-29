//! Testes de ponta a ponta: executam o binário `camazotz` sobre o corpus público.

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use camazotz_spec::Spec;

/// Tempo máximo para o simulador anunciar o endereço em que escuta.
const ANNOUNCE_TIMEOUT: Duration = Duration::from_secs(20);
/// Prefixo da linha em que o simulador anuncia o endereço.
const ANNOUNCE_PREFIX: &str = "simulator listening on ";

fn corpus(protocol: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../corpus")
        .join(protocol)
        .join("capture.pcap")
}

/// Diretório de trabalho próprio de cada teste, dentro do alvo de build.
fn workdir(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("cli-e2e").join(name);
    std::fs::create_dir_all(&dir).expect("create the test work directory");
    dir
}

fn camazotz(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_camazotz"))
        .args(args)
        .output()
        .expect("run the camazotz binary")
}

fn as_str(path: &Path) -> &str {
    path.to_str().expect("test paths are UTF-8")
}

fn infer(protocol: &str, dir: &Path) -> PathBuf {
    let spec = dir.join("spec.json");
    let output = camazotz(&["infer", as_str(&corpus(protocol)), "-o", as_str(&spec)]);
    assert!(
        output.status.success(),
        "infer {protocol} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    spec
}

fn percent(json: &[u8], field: &str) -> f64 {
    let value: serde_json::Value = serde_json::from_slice(json).expect("the report is valid JSON");
    value[field]
        .as_f64()
        .unwrap_or_else(|| panic!("the report has no numeric `{field}`: {value}"))
}

/// Simulador em segundo plano; o processo é encerrado quando o dono sai de escopo.
struct RunningSimulator {
    child: Child,
    address: String,
}

impl RunningSimulator {
    fn start(spec: &Path, recording: &Path, log: &Path) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_camazotz"))
            .args(["simulate", "--spec", as_str(spec), "--recording", as_str(recording)])
            .args(["--listen", "127.0.0.1:0", "--log", as_str(log)])
            .stderr(Stdio::piped())
            .spawn()
            .expect("start the simulator");
        let stderr = child.stderr.take().expect("the simulator stderr is piped");
        let (sender, receiver) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                if let Some(rest) = line.strip_prefix(ANNOUNCE_PREFIX) {
                    let address = rest.split_whitespace().next().unwrap_or_default().to_string();
                    if sender.send(address).is_err() {
                        break;
                    }
                }
            }
        });
        match receiver.recv_timeout(ANNOUNCE_TIMEOUT) {
            Ok(address) => Self { child, address },
            Err(err) => {
                child.kill().expect("stop the simulator that never announced");
                child.wait().expect("reap the simulator");
                panic!("the simulator did not announce its address: {err}");
            }
        }
    }
}

impl Drop for RunningSimulator {
    fn drop(&mut self) {
        self.child.kill().expect("stop the simulator");
        self.child.wait().expect("reap the simulator");
    }
}

#[test]
fn infer_modbus_writes_a_spec_that_round_trips() {
    let spec = infer("modbus", &workdir("infer-modbus"));
    let text = std::fs::read_to_string(spec).expect("read the spec");
    let parsed = Spec::from_json(&text).expect("the spec parses back");
    assert_eq!(parsed.to_json().expect("serialize again"), text);
    assert_eq!(parsed.protocol.port, Some(502));
}

#[test]
fn infer_mqtt_writes_a_spec_that_round_trips() {
    let spec = infer("mqtt", &workdir("infer-mqtt"));
    let text = std::fs::read_to_string(spec).expect("read the spec");
    let parsed = Spec::from_json(&text).expect("the spec parses back");
    assert_eq!(parsed.to_json().expect("serialize again"), text);
}

#[test]
fn infer_dns_writes_a_spec_that_round_trips() {
    let spec = infer("dns", &workdir("infer-dns"));
    let text = std::fs::read_to_string(spec).expect("read the spec");
    let parsed = Spec::from_json(&text).expect("the spec parses back");
    assert_eq!(parsed.to_json().expect("serialize again"), text);
}

#[test]
fn infer_prints_a_summary_of_the_specification() {
    let dir = workdir("infer-summary");
    let output = camazotz(&["infer", as_str(&corpus("modbus")), "-o", as_str(&dir.join("spec.json"))]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.starts_with("Specification for "), "unexpected summary: {stdout}");
}

#[test]
fn infer_with_a_missing_capture_exits_with_the_failure_code() {
    let dir = workdir("infer-missing");
    let output = camazotz(&[
        "infer",
        as_str(&dir.join("does-not-exist.pcap")),
        "-o",
        as_str(&dir.join("spec.json")),
    ]);
    assert_eq!(output.status.code(), Some(1));
    assert!(!output.stderr.is_empty(), "the error message goes to stderr");
}

#[test]
fn infer_without_an_output_path_exits_with_the_usage_code() {
    let output = camazotz(&["infer", as_str(&corpus("modbus"))]);
    assert_eq!(output.status.code(), Some(2));
}

#[test]
fn emit_report_writes_markdown() {
    let dir = workdir("emit-report");
    let spec = infer("modbus", &dir);
    let report = dir.join("report.md");
    let output = camazotz(&[
        "emit",
        "report",
        "--spec",
        as_str(&spec),
        "--capture",
        as_str(&corpus("modbus")),
        "-o",
        as_str(&report),
    ]);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let text = std::fs::read_to_string(report).expect("read the report");
    assert!(text.starts_with('#'), "the report starts with a Markdown heading");
}

#[test]
fn infer_prints_a_states_line_and_emit_diagram_draws_the_machine() {
    let dir = workdir("emit-diagram");
    let spec_path = dir.join("spec.json");
    let output = camazotz(&["infer", as_str(&corpus("mqtt")), "-o", as_str(&spec_path)]);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert!(String::from_utf8_lossy(&output.stdout).contains("States: "));
    let spec = Spec::from_json(&std::fs::read_to_string(&spec_path).expect("read the spec")).expect("valid spec");
    assert!(spec.states.is_some(), "the inferred spec has states");

    let mermaid = camazotz(&["emit", "diagram", "--spec", as_str(&spec_path)]);
    assert!(mermaid.status.success(), "{}", String::from_utf8_lossy(&mermaid.stderr));
    assert!(String::from_utf8_lossy(&mermaid.stdout).starts_with("flowchart LR"));

    let dot = dir.join("conversation.dot");
    let output = camazotz(&[
        "emit",
        "diagram",
        "--spec",
        as_str(&spec_path),
        "--format",
        "dot",
        "-o",
        as_str(&dot),
    ]);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert!(
        std::fs::read_to_string(dot)
            .expect("read the diagram")
            .starts_with("digraph")
    );
}

#[test]
fn infer_with_a_states_k_out_of_range_fails() {
    let dir = workdir("states-k");
    let spec = dir.join("spec.json");
    let output = camazotz(&[
        "infer",
        as_str(&corpus("modbus")),
        "--states-k",
        "9",
        "-o",
        as_str(&spec),
    ]);
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("--states-k"));
}

#[test]
fn coverage_of_the_spec_over_its_own_capture_explains_most_messages() {
    let dir = workdir("coverage");
    let spec = infer("modbus", &dir);
    let output = camazotz(&["coverage", "--spec", as_str(&spec), as_str(&corpus("modbus")), "--json"]);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let explained = percent(&output.stdout, "explained_percent");
    assert!(explained > 50.0, "only {explained}% of the messages are explained");
}

#[test]
fn coverage_outside_the_range_of_min_percent_exits_with_the_usage_code() {
    let dir = workdir("coverage-range");
    let spec = infer("modbus", &dir);
    let output = camazotz(&[
        "coverage",
        "--spec",
        as_str(&spec),
        as_str(&corpus("modbus")),
        "--min-percent",
        "100.1",
    ]);
    assert_eq!(output.status.code(), Some(2));
}

#[test]
fn coverage_of_a_foreign_capture_below_min_percent_exits_with_the_check_code() {
    let dir = workdir("coverage-foreign");
    let spec = infer("modbus", &dir);
    let output = camazotz(&[
        "coverage",
        "--spec",
        as_str(&spec),
        as_str(&corpus("dns")),
        "--min-percent",
        "100",
    ]);
    assert_eq!(
        output.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn simulate_without_a_mode_exits_with_the_usage_code() {
    let dir = workdir("simulate-usage");
    let spec = infer("modbus", &dir);
    let output = camazotz(&[
        "simulate",
        "--spec",
        as_str(&spec),
        "--recording",
        as_str(&corpus("modbus")),
    ]);
    assert_eq!(output.status.code(), Some(2));
}

#[test]
fn diff_between_two_simulators_of_the_same_recording_reports_most_responses_equivalent() {
    let dir = workdir("simulate-diff");
    let spec = infer("modbus", &dir);
    let recording = corpus("modbus");
    let first = RunningSimulator::start(&spec, &recording, &dir.join("a.jsonl"));
    let second = RunningSimulator::start(&spec, &recording, &dir.join("b.jsonl"));
    let output = camazotz(&[
        "diff",
        "--spec",
        as_str(&spec),
        "--a",
        &first.address,
        "--b",
        &second.address,
        "--requests",
        as_str(&recording),
        "--json",
    ]);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let equivalent = percent(&output.stdout, "equivalent_percent");
    println!("equivalent_percent={equivalent}");
    // Dois simuladores da mesma gravação seguem a mesma regra de contador: o piso é o valor medido.
    assert!(
        equivalent >= 100.0,
        "only {equivalent}% of the responses are equivalent"
    );
}

#[test]
fn given_nothing_measured_when_reading_the_docs_and_help_then_they_say_code_4_wins_over_min_percent() {
    let docs = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/fidelity.md"))
        .expect("read docs/fidelity.md");
    assert!(
        !docs.contains("still exits `3`"),
        "the doc still says nothing measured exits 3"
    );
    assert!(
        docs.contains("exits `4` even when those flags are given"),
        "the doc does not state code 4 wins"
    );
    let help = String::from_utf8_lossy(&camazotz(&["--help"]).stdout).into_owned();
    assert!(help.contains("also with `--min-percent`"), "{help}");
}
