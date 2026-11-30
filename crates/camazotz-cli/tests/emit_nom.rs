//! `emit nom` sobre os corpora sintéticos: o crate gerado compila sem avisos, e seus testes gravados leem cada mensagem
//! da captura até o fim com o tipo que a especificação atribui.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;

/// Corpora do critério 2 e os argumentos de papel de cada um (`textrpc` só nomeia o lado do cliente).
const CORPORA: [(&str, &[&str]); 5] = [
    ("modbus", &["--role", "server"]),
    ("crcframe", &["--role", "server"]),
    ("textrpc", &["--role", "client"]),
    ("nesttlv", &["--role", "server"]),
    ("mixseg", &["--role", "server"]),
];

fn corpus_dir(protocol: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../corpus")
        .join(protocol)
}

fn workdir(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("emit-nom").join(name);
    std::fs::remove_dir_all(&dir).ok(); // sobra de execução anterior; ausente é o caso comum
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

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn infer(protocol: &str, dir: &Path) -> PathBuf {
    let spec = dir.join("spec.json");
    let capture = corpus_dir(protocol).join("capture.pcap");
    let mut args = vec!["infer", text(&capture), "-o", text(&spec)];
    if protocol == "textrpc" {
        args.extend(["--role", "client"]);
    }
    let output = camazotz(&args);
    assert!(output.status.success(), "{}", stderr(&output));
    spec
}

fn emit_nom(spec: &Path, out: &Path, extra: &[&str]) -> Output {
    let mut args = vec!["emit", "nom", "--spec", text(spec), "-o", text(out)];
    args.extend_from_slice(extra);
    camazotz(&args)
}

fn emit_with_capture(protocol: &str, spec: &Path, out: &Path) -> Output {
    let capture = corpus_dir(protocol).join("capture.pcap");
    let roles = CORPORA
        .iter()
        .find(|(name, _)| *name == protocol)
        .map(|(_, roles)| *roles)
        .expect("a corpus of the list");
    let mut extra = vec!["--capture", text(&capture)];
    extra.extend_from_slice(roles);
    emit_nom(spec, out, &extra)
}

/// Roda os testes do crate gerado, sem rede e com os avisos como erro.
fn cargo_test(crate_dir: &Path) -> Output {
    let target = Path::new(env!("CARGO_TARGET_TMPDIR")).join("emit-nom-target");
    Command::new("cargo")
        .args(["test", "--offline", "--quiet"])
        .current_dir(crate_dir)
        .env("CARGO_TARGET_DIR", target)
        .env("RUSTFLAGS", "-D warnings")
        .output()
        .expect("run cargo test")
}

fn assert_crate_passes(protocol: &str) {
    let dir = workdir(protocol);
    let spec = infer(protocol, &dir);
    let crate_dir = dir.join("crate");
    let emitted = emit_with_capture(protocol, &spec, &crate_dir);
    assert!(emitted.status.success(), "{protocol}: {}", stderr(&emitted));
    let run = cargo_test(&crate_dir);
    assert!(
        run.status.success(),
        "{protocol}: the generated crate fails\n{}\n{}",
        String::from_utf8_lossy(&run.stdout),
        stderr(&run)
    );
}

#[test]
fn given_the_modbus_corpus_when_testing_the_generated_crate_then_it_builds_and_passes() {
    assert_crate_passes("modbus");
}

#[test]
fn given_the_crcframe_corpus_when_testing_the_generated_crate_then_it_builds_and_passes() {
    assert_crate_passes("crcframe");
}

#[test]
fn given_the_textrpc_corpus_when_testing_the_generated_crate_then_it_builds_and_passes() {
    assert_crate_passes("textrpc");
}

#[test]
fn given_the_nesttlv_corpus_when_testing_the_generated_crate_then_it_builds_and_passes() {
    assert_crate_passes("nesttlv");
}

#[test]
fn given_the_mixseg_corpus_when_testing_the_generated_crate_then_it_builds_and_passes() {
    assert_crate_passes("mixseg");
}

#[test]
fn given_the_nesttlv_spec_when_emitting_then_the_block_reader_descends_at_least_three_levels() {
    let dir = workdir("nesttlv-depth");
    let spec = infer("nesttlv", &dir);
    let crate_dir = dir.join("crate");
    let emitted = emit_nom(&spec, &crate_dir, &[]);
    assert!(emitted.status.success(), "{}", stderr(&emitted));
    let lib = std::fs::read_to_string(crate_dir.join("src/lib.rs")).expect("read the generated lib");
    let depth: usize = lib
        .lines()
        .find_map(|line| {
            let rest = line.strip_prefix("pub const BLOCK_MAX_DEPTH_")?;
            rest.split('=').nth(1)?.trim().trim_end_matches(';').parse().ok()
        })
        .expect("the nested protocol has a block depth constant");
    // Duas descidas em blocos construídos levam a folhas no terceiro nível.
    assert!(
        depth >= 2,
        "the block reader allows {depth} descent(s), expected at least 2"
    );
}

/// Especificação de `crcframe` em que o campo constante `field_04` (4 bytes, não nulos na captura) do tipo `to_device.op_0x01` é marcado (ou não) como
/// sensível.
fn spec_with_serial(dir: &Path, masked: bool) -> PathBuf {
    let mut spec: Value =
        serde_json::from_str(&std::fs::read_to_string(infer("crcframe", dir)).expect("read the spec"))
            .expect("spec is JSON");
    if masked {
        spec["sensitive"] = serde_json::json!([
            { "message": "to_device.op_0x01", "field": "field_04", "kind": "serial" }
        ]);
    }
    let path = dir.join(if masked { "masked.json" } else { "plain.json" });
    std::fs::write(&path, serde_json::to_vec(&spec).expect("serialize")).expect("write the spec");
    path
}

fn messages_of(spec: &Path, out: &Path) -> Vec<(String, String, String)> {
    let emitted = emit_with_capture("crcframe", spec, out);
    assert!(emitted.status.success(), "{}", stderr(&emitted));
    std::fs::read_to_string(out.join("tests/messages.txt"))
        .expect("read the recorded messages")
        .lines()
        .map(|line| {
            let mut parts = line.splitn(3, ' ');
            let mut next = || parts.next().expect("three columns").to_owned();
            (next(), next(), next())
        })
        .collect()
}

#[test]
fn given_a_sensitive_field_when_recording_messages_then_its_bytes_are_zeroed() {
    let dir = workdir("masked");
    let plain = messages_of(&spec_with_serial(&dir, false), &dir.join("plain"));
    let masked = messages_of(&spec_with_serial(&dir, true), &dir.join("masked"));
    assert_eq!(plain.len(), masked.len());
    let mut changed = 0;
    for (before, after) in plain.iter().zip(&masked) {
        assert_eq!((&before.0, &before.1), (&after.0, &after.1), "same message, same order");
        if before.2 == after.2 {
            continue;
        }
        changed += 1;
        assert_eq!(before.2.len(), after.2.len(), "masking keeps the length");
        let differing: Vec<usize> = (0..before.2.len() / 2)
            .filter(|at| before.2[at * 2..at * 2 + 2] != after.2[at * 2..at * 2 + 2])
            .collect();
        assert!(differing.len() <= 4, "only the 4-byte field changes: {differing:?}");
        for at in differing {
            assert_eq!(&after.2[at * 2..at * 2 + 2], "00", "the masked byte is zero");
        }
    }
    assert!(changed > 0, "the capture has a message of the marked type");
}

#[test]
fn given_a_name_that_is_not_a_crate_name_when_emitting_then_it_is_a_usage_error() {
    let dir = workdir("bad-name");
    let spec = infer("crcframe", &dir);
    let output = emit_nom(&spec, &dir.join("crate"), &["--name", "9 bad name"]);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert!(!dir.join("crate").exists(), "nothing is written for a refused name");
}

#[test]
fn given_no_output_directory_when_emitting_then_it_is_a_usage_error() {
    let dir = workdir("no-output");
    let spec = infer("crcframe", &dir);
    let output = camazotz(&["emit", "nom", "--spec", text(&spec)]);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
}

#[test]
fn given_a_spec_without_messages_when_emitting_then_it_fails() {
    let dir = workdir("empty");
    let mut spec: Value =
        serde_json::from_str(&std::fs::read_to_string(infer("crcframe", &dir)).expect("read the spec"))
            .expect("spec is JSON");
    spec["messages"] = serde_json::json!([]);
    spec["sensitive"] = serde_json::json!([]);
    let path = dir.join("empty.json");
    std::fs::write(&path, serde_json::to_vec(&spec).expect("serialize")).expect("write the spec");
    let output = emit_nom(&path, &dir.join("crate"), &[]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
}

#[test]
fn given_a_spec_with_rules_when_emitting_then_stderr_counts_the_rules_kept_as_documentation() {
    let dir = workdir("stderr");
    let spec = infer("modbus", &dir);
    let output = emit_nom(&spec, &dir.join("crate"), &[]);
    assert!(output.status.success(), "{}", stderr(&output));
    let line = stderr(&output);
    assert!(
        line.starts_with("nom: ") && line.contains("rule(s)") && line.contains("kept as documentation only"),
        "{line}"
    );
}

#[test]
fn given_a_spec_with_second_level_tlv_keys_when_emitting_then_stderr_counts_them_as_kept() {
    let dir = workdir("tlv-keys");
    let spec = infer("tlvkeyed", &dir);
    let output = emit_nom(&spec, &dir.join("crate"), &[]);
    assert!(output.status.success(), "{}", stderr(&output));
    let line = stderr(&output);
    assert!(
        line.contains("second-level TLV keys kept as documentation only"),
        "{line}"
    );
}
