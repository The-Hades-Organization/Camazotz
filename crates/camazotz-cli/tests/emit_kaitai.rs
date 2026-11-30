//! `emit kaitai` sobre os corpora sintéticos: o `.ksy` de cada protocolo é comparado com um snapshot, o interpretador do
//! modelo tipado lê toda mensagem da captura até o fim com o tipo que a especificação atribui, e, com o compilador do
//! Kaitai no `PATH`, o arquivo compila.
//!
//! Para regravar os snapshots depois de uma mudança intencional: `UPDATE_SNAPSHOTS=1 cargo test --test emit_kaitai`.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

use camazotz_capture::{DeviceRole, Filter};
use camazotz_cli::dataset::Dataset;
use camazotz_cli::profile::Profile;
use camazotz_emit::{KaitaiOptions, KsyFile, build_kaitai};
use camazotz_sim::{CapturedMessage, measure_coverage};
use camazotz_spec::{Direction, Spec};
use serde_json::Value;

/// Corpora do critério 2 e o papel do dispositivo em cada um (`textrpc` só nomeia o lado do cliente).
const CORPORA: [(&str, DeviceRole); 5] = [
    ("modbus", DeviceRole::Server),
    ("crcframe", DeviceRole::Server),
    ("textrpc", DeviceRole::Client),
    ("nesttlv", DeviceRole::Server),
    ("mixseg", DeviceRole::Server),
];

fn corpus_dir(protocol: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../corpus")
        .join(protocol)
}

fn workdir(name: &str) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let unique = format!("{}-{}-{name}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("emit-kaitai").join(unique);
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

/// Infere a especificação do corpus.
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

fn emit_kaitai(spec: &Path, out: &Path, extra: &[&str]) -> Output {
    let mut args = vec!["emit", "kaitai", "--spec", text(spec), "-o", text(out)];
    args.extend_from_slice(extra);
    camazotz(&args)
}

fn load_spec(path: &Path) -> Spec {
    Spec::from_json(&std::fs::read_to_string(path).expect("read the spec")).expect("parse the spec")
}

fn load_messages(protocol: &str, role: DeviceRole) -> Vec<CapturedMessage> {
    let profile = Profile {
        name: None,
        role,
        transport: None,
        port: None,
        filter: Filter::default(),
        decryption: None,
        udp_idle: std::time::Duration::from_secs(60),
    };
    let dataset = Dataset::load(&corpus_dir(protocol).join("capture.pcap"), &profile).expect("load the capture");
    dataset
        .timeline
        .iter()
        .map(|message| CapturedMessage {
            direction: message.direction,
            bytes: message.bytes.clone(),
        })
        .collect()
}

/// O tipo que a especificação atribui à mensagem; `None` quando a própria especificação não a explica (nenhum tipo casa
/// ou algum campo foge das regras do tipo): essas o `.ksy` não tem como ler.
fn type_of(spec: &Spec, message: &CapturedMessage) -> Option<String> {
    let report = measure_coverage(spec, std::slice::from_ref(message));
    report.by_type.first().map(|explained| explained.message_type.clone())
}

/// O id do tipo no `.ksy` para o tipo que a especificação atribui.
fn ksy_id(file: &KsyFile, message_type: &str) -> String {
    file.idents
        .get(message_type)
        .unwrap_or_else(|| panic!("`{message_type}` is not a type of the file"))
        .clone()
}

fn model(spec: &Spec) -> KsyFile {
    build_kaitai(spec, &KaitaiOptions { name: None })
        .expect("build the model")
        .0
}

#[test]
fn given_a_corpus_capture_when_interpreting_the_model_then_every_message_is_read_to_the_end() {
    for (protocol, role) in CORPORA {
        let dir = workdir(protocol);
        let spec = load_spec(&infer(protocol, &dir));
        let file = model(&spec);
        let messages = load_messages(protocol, role);
        assert!(!messages.is_empty(), "{protocol}: the capture has no message");
        let mut failures = Vec::new();
        let mut unexplained = 0;
        for (index, message) in messages.iter().enumerate() {
            let Some(expected) = type_of(&spec, message) else {
                unexplained += 1;
                continue;
            };
            let expected = ksy_id(&file, &expected);
            // Tipo fora do switch (sem opcode nem chave) só se lê pelo nome.
            if message.direction == Direction::ClientToDevice && file.in_switch(&expected) {
                let chosen = file.dispatch_type(&message.bytes);
                if chosen.as_deref() != Some(expected.as_str()) {
                    failures.push(format!("#{index}: the switch chose {chosen:?}, expected {expected}"));
                    continue;
                }
            }
            if let Err(err) = file.parse(&expected, &message.bytes) {
                failures.push(format!("#{index} ({expected}): {err}"));
            }
        }
        assert!(
            unexplained < messages.len(),
            "{protocol}: the specification explains no message"
        );
        eprintln!(
            "{protocol}: {} message(s) read, {unexplained} left to the specification",
            messages.len() - unexplained
        );
        assert!(
            failures.is_empty(),
            "{protocol}: {} of {} messages not read:\n{}",
            failures.len(),
            messages.len(),
            failures.iter().take(10).cloned().collect::<Vec<_>>().join("\n")
        );
    }
}

#[test]
fn given_the_corpus_specs_when_emitting_kaitai_then_the_files_match_their_snapshots() {
    for (protocol, _) in CORPORA {
        let dir = workdir(protocol);
        let spec = infer(protocol, &dir);
        let out = dir.join(format!("{protocol}.ksy"));
        let output = emit_kaitai(&spec, &out, &["--name", protocol]);
        assert!(output.status.success(), "{}", stderr(&output));
        let generated = std::fs::read_to_string(&out).expect("read the .ksy");
        let snapshot = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/snapshots/kaitai")
            .join(format!("{protocol}.ksy"));
        if std::env::var_os("UPDATE_SNAPSHOTS").is_some() {
            std::fs::create_dir_all(snapshot.parent().expect("has a parent")).expect("create the snapshot directory");
            std::fs::write(&snapshot, &generated).expect("write the snapshot");
        }
        let expected = std::fs::read_to_string(&snapshot).expect("read the snapshot (UPDATE_SNAPSHOTS=1 creates it)");
        assert!(generated == expected, "{protocol}: the .ksy differs from its snapshot");
    }
}

#[test]
fn given_the_kaitai_compiler_when_compiling_the_corpus_files_then_they_compile() {
    if Command::new("kaitai-struct-compiler")
        .arg("--version")
        .output()
        .is_err()
    {
        eprintln!("kaitai-struct-compiler not found: compile check skipped");
        return;
    }
    for (protocol, _) in CORPORA {
        let dir = workdir(protocol);
        let spec = infer(protocol, &dir);
        let out = dir.join(format!("{protocol}.ksy"));
        let output = emit_kaitai(&spec, &out, &["--name", protocol]);
        assert!(output.status.success(), "{}", stderr(&output));
        let target = dir.join("compiled");
        std::fs::create_dir_all(&target).expect("create the output directory");
        let compiled = Command::new("kaitai-struct-compiler")
            .args(["--target", "python", "-d", text(&target), text(&out)])
            .output()
            .expect("run the compiler");
        assert!(
            compiled.status.success(),
            "{protocol}: {}{}",
            String::from_utf8_lossy(&compiled.stdout),
            stderr(&compiled)
        );
    }
}

#[test]
fn given_the_nesttlv_spec_when_interpreting_the_model_then_blocks_nest_to_depth_three_and_beyond() {
    let spec = load_spec(&infer("nesttlv", &workdir("nesttlv")));
    let file = model(&spec);
    let messages = load_messages("nesttlv", DeviceRole::Server);
    let mut deepest = 0;
    for message in &messages {
        let Some(expected) = type_of(&spec, message) else {
            continue;
        };
        let expected = ksy_id(&file, &expected);
        let nested = file
            .parse_deep(&expected, &message.bytes)
            .expect("the nested message is read to the end");
        deepest = deepest.max(nested);
    }
    // Duas descidas em blocos construídos levam a folhas no terceiro nível.
    assert!(
        deepest >= 2,
        "the capture reaches {deepest} constructed level(s), expected at least 2"
    );
}

/// Especificação de `crcframe` em que um campo constante de 4 bytes do tipo `to_device.op_0x01` guarda um valor
/// fictício e único (`QZXJ`); `masked` marca (ou não) esse campo como sensível.
fn spec_with_serial(dir: &Path, masked: bool) -> PathBuf {
    let mut spec: Value =
        serde_json::from_str(&std::fs::read_to_string(infer("crcframe", dir)).expect("read the spec"))
            .expect("spec is JSON");
    let kind = spec["messages"]
        .as_array_mut()
        .expect("messages")
        .iter_mut()
        .find(|kind| kind["id"] == "to_device.op_0x01")
        .expect("the opcode 0x01 type");
    let field = kind["fields"]
        .as_array_mut()
        .expect("fields")
        .iter_mut()
        .find(|field| field["name"] == "field_02")
        .expect("the constant field");
    field["value"] = Value::from("515a584a");
    if masked {
        spec["sensitive"] = serde_json::json!([
            { "message": "to_device.op_0x01", "field": "field_02", "kind": "serial" }
        ]);
    }
    let path = dir.join(if masked { "masked.json" } else { "plain.json" });
    std::fs::write(&path, serde_json::to_vec(&spec).expect("serialize")).expect("write the spec");
    path
}

#[test]
fn given_a_masked_serial_when_emitting_kaitai_then_no_recorded_value_is_written() {
    let dir = workdir("mask");
    let control = dir.join("control.ksy");
    assert!(
        emit_kaitai(&spec_with_serial(&dir, false), &control, &[])
            .status
            .success()
    );
    let literal = std::fs::read_to_string(&control).expect("read the .ksy");
    assert!(
        literal.contains("0x51, 0x5a, 0x58, 0x4a"),
        "without the mark the constant is written as contents (control)"
    );

    let out = dir.join("masked.ksy");
    let output = emit_kaitai(&spec_with_serial(&dir, true), &out, &[]);
    assert!(output.status.success(), "{}", stderr(&output));
    let generated = std::fs::read_to_string(&out).expect("read the .ksy");
    assert!(
        !generated.contains("0x51, 0x5a, 0x58, 0x4a"),
        "the recorded value is in the output"
    );
    assert!(
        generated.contains("masked (serial)"),
        "the mask is not documented:\n{generated}"
    );
}

#[test]
fn given_an_invalid_name_when_emitting_kaitai_then_it_exits_with_two() {
    let dir = workdir("name");
    let spec = infer("modbus", &dir);
    for name in ["!!!", "123", "with/slash"] {
        let output = emit_kaitai(&spec, &dir.join("x.ksy"), &["--name", name]);
        assert_eq!(output.status.code(), Some(2), "--name {name}: {}", stderr(&output));
    }
}

#[test]
fn given_a_spec_without_messages_when_emitting_kaitai_then_it_exits_with_one() {
    let dir = workdir("empty");
    let spec = infer("modbus", &dir);
    let mut value: Value =
        serde_json::from_str(&std::fs::read_to_string(&spec).expect("read the spec")).expect("spec is JSON");
    value["messages"] = Value::Array(Vec::new());
    // Tudo o que aponta para um tipo de mensagem sai junto, senão a especificação deixa de carregar.
    let object = value.as_object_mut().expect("spec is an object");
    object.retain(|key, value| {
        matches!(key.as_str(), "protocol" | "messages") || !(value.is_array() || value.is_object())
    });
    let empty = dir.join("empty.json");
    std::fs::write(&empty, value.to_string()).expect("write the spec");
    let output = emit_kaitai(&empty, &dir.join("x.ksy"), &[]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("specification has no message type"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn given_a_spec_with_rules_when_emitting_kaitai_then_stderr_counts_the_parts_kept_as_documentation() {
    let dir = workdir("stderr");
    let spec = infer("crcframe", &dir);
    let output = emit_kaitai(&spec, &dir.join("x.ksy"), &[]);
    assert!(output.status.success(), "{}", stderr(&output));
    let message = stderr(&output);
    assert!(
        message.contains("kaitai: ") && message.contains("kept as documentation only"),
        "{message}"
    );
}

#[test]
fn given_the_nesttlv_spec_when_emitting_then_the_tag_cases_are_nested_under_cases() {
    let dir = workdir("nesttlv-indent");
    let spec = infer("nesttlv", &dir);
    let out = dir.join("nesttlv.ksy");
    let output = emit_kaitai(&spec, &out, &[]);
    assert!(output.status.success(), "{}", stderr(&output));
    let ksy = std::fs::read_to_string(&out).expect("read the .ksy");
    let lines: Vec<&str> = ksy.lines().collect();
    let at = lines
        .iter()
        .position(|line| line.trim() == "cases:")
        .expect("a switch with cases");
    let indent = |line: &str| line.len() - line.trim_start().len();
    assert!(
        indent(lines[at + 1]) > indent(lines[at]),
        "the cases must be children of `cases:`:\n{}",
        lines[at..=at + 1].join("\n")
    );
}
