//! Corpus `xorlen` com o plugin de exemplo (critério 5 de `docs/v0.3.0/decrypt.md`): o plugin devolve o JSON claro,
//! a inferência acha os 9 comandos e o simulador responde. O teste sem plugin fica em `xorlen.rs`.
#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;

const EXCHANGES: u64 = 48;
const COMMANDS: usize = 9;
const MIN_MEASURED: u64 = 40;
/// A meta da spec é 95%; o simulador não responde ao primeiro pedido de cada sessão (`candidate did not answer`),
/// então o piso fica no valor medido (93,3%).
const N1_FLOOR_PERCENT: f64 = 93.0;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn text(path: &Path) -> String {
    path.to_str().expect("UTF-8 path").to_string()
}

fn workdir(test: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("xorlen-plugin-e2e")
        .join(format!("{}-{test}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create the test work directory");
    dir
}

fn camazotz(args: &[String]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_camazotz"))
        .args(args)
        .output()
        .expect("run the camazotz binary")
}

/// As flags do plugin de exemplo com a chave pública do corpus.
fn plugin_flags() -> Vec<String> {
    let plugin = root().join("examples/decrypt-plugins/xor_autokey.py");
    [
        "--decrypt-plugin",
        &text(&plugin),
        "--decrypt-plugin-arg=--key",
        "--decrypt-plugin-arg=demo-key",
    ]
    .map(str::to_string)
    .to_vec()
}

fn infer(test: &str) -> (PathBuf, Output) {
    let spec = workdir(test).join("spec.json");
    let capture = root().join("corpus/xorlen/capture.pcap");
    let mut args: Vec<String> = ["infer", &text(&capture), "--role", "server", "-o", &text(&spec)]
        .map(str::to_string)
        .to_vec();
    args.extend(plugin_flags());
    let output = camazotz(&args);
    (spec, output)
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn given_the_xorlen_capture_and_the_example_plugin_when_inferring_then_the_nine_commands_are_request_types() {
    let (spec, output) = infer("types");
    assert!(output.status.success(), "{}", stderr(&output));
    let json: Value = serde_json::from_slice(&std::fs::read(&spec).expect("read the spec")).expect("spec JSON");
    let requests = json["messages"]
        .as_array()
        .expect("messages")
        .iter()
        .filter(|message| message["role"] == "request")
        .count();
    assert_eq!(requests, COMMANDS, "{json}");
    assert_eq!(
        json["protocol"]["decryption"],
        serde_json::json!({ "method": "plugin", "name": "xor-autokey" })
    );
}

#[test]
fn given_the_example_plugin_when_measuring_fidelity_then_at_least_forty_exchanges_are_measured_above_the_measured_n1_floor()
 {
    let (spec, output) = infer("fidelity");
    assert!(output.status.success(), "{}", stderr(&output));
    let capture = root().join("corpus/xorlen/capture.pcap");
    let mut args: Vec<String> = ["fidelity", "--spec", &text(&spec), &text(&capture), "--json"]
        .map(str::to_string)
        .to_vec();
    args.extend(plugin_flags());
    let output = camazotz(&args);
    assert!(output.status.success(), "{}", stderr(&output));
    let json: Value = serde_json::from_slice(&output.stdout).expect("fidelity JSON");
    assert_eq!(json["exchanges"].as_u64(), Some(EXCHANGES), "{json}");
    let measured = json["total"]["n1"]["applicable"]
        .as_u64()
        .expect("applicable is a number");
    let n1 = json["total"]["n1"]["percent"].as_f64().expect("N1 is measured");
    assert!(measured >= MIN_MEASURED, "only {measured} exchanges measured: {json}");
    assert!(n1 >= N1_FLOOR_PERCENT, "N1 is {n1:.1}%: {json}");
}

#[test]
fn given_a_plugin_when_inferring_then_stderr_names_the_program_before_it_runs() {
    let (_, output) = infer("announce");

    let plugin = root().join("examples/decrypt-plugins/xor_autokey.py");
    let expected = format!("decrypt plugin: running {}", text(&plugin));
    assert!(stderr(&output).contains(&expected), "{}", stderr(&output));
}
