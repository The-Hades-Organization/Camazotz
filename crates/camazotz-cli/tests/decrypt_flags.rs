//! Flags de decifração (`docs/v0.3.0/decrypt.md`, "CLI contract"): conflitos, faixa do prazo e a chave do manifesto.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const EXIT_USAGE: i32 = 2;

fn capture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/tlsrpc/capture.pcap")
}

fn workdir(test: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("decrypt-flags")
        .join(format!("{}-{test}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create the test work directory");
    dir
}

fn infer(extra: &[&str]) -> Output {
    let capture = capture();
    let mut command = Command::new(env!("CARGO_BIN_EXE_camazotz"));
    command
        .args(["infer", capture.to_str().expect("UTF-8 path"), "--role", "server", "-o"])
        .arg(workdir("out").join("spec.json"))
        .args(extra);
    command.output().expect("run the camazotz binary")
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn given_both_decryption_flags_when_inferring_then_usage_error() {
    let output = infer(&["--tls-keylog", "keys.log", "--decrypt-plugin", "plugin.py"]);
    assert_eq!(output.status.code(), Some(EXIT_USAGE), "{}", stderr(&output));
    assert!(stderr(&output).contains("cannot be used with"), "{}", stderr(&output));
}

#[test]
fn given_a_plugin_argument_without_a_plugin_when_inferring_then_usage_error() {
    let output = infer(&["--decrypt-plugin-arg=--key"]);
    assert_eq!(output.status.code(), Some(EXIT_USAGE), "{}", stderr(&output));
    assert!(stderr(&output).contains("--decrypt-plugin"), "{}", stderr(&output));
}

#[test]
fn given_a_timeout_outside_the_range_when_inferring_then_usage_error() {
    for value in ["99", "600001"] {
        let output = infer(&["--decrypt-plugin", "plugin.py", "--decrypt-plugin-timeout-ms", value]);
        assert_eq!(output.status.code(), Some(EXIT_USAGE), "{value}: {}", stderr(&output));
    }
}

#[test]
fn given_a_missing_key_log_file_when_inferring_then_it_fails_naming_the_file() {
    let output = infer(&["--tls-keylog", "/nonexistent/keys.log"]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(stderr(&output).contains("/nonexistent/keys.log"), "{}", stderr(&output));
}

#[test]
fn given_a_plugin_that_does_not_exist_when_inferring_then_it_fails_naming_the_plugin() {
    let output = infer(&["--decrypt-plugin", "/nonexistent/plugin"]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("plugin /nonexistent/plugin"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn given_a_manifest_key_and_a_flag_when_inferring_then_they_conflict() {
    let manifest = workdir("manifest").join("manifest.toml");
    std::fs::write(
        &manifest,
        "id = \"target-01\"\n[[channel]]\nname = \"bus\"\nrole = \"server\"\ntransport = \"tcp\"\nport = 7600\n\
         expected_level = \"N1\"\ntls_keylog = \"keys.log\"\n",
    )
    .expect("write the manifest");
    let capture = capture();
    let output = Command::new(env!("CARGO_BIN_EXE_camazotz"))
        .args(["infer", capture.to_str().expect("UTF-8 path"), "-o"])
        .arg(workdir("manifest").join("spec.json"))
        .arg("--manifest")
        .arg(&manifest)
        .args(["--tls-keylog", "other.log"])
        .output()
        .expect("run the camazotz binary");
    assert_eq!(output.status.code(), Some(EXIT_USAGE), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("conflict with `tls_keylog`"),
        "{}",
        stderr(&output)
    );
}
