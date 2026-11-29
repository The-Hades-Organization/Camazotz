//! `infer` com ajustes do humano: reaplicação sobre a reanálise, `--overrides` e erro com dica.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use camazotz_spec::{Override, OverrideAction, OverrideTarget, Spec};

fn corpus(protocol: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../corpus")
        .join(protocol)
        .join("capture.pcap")
}

/// Diretório limpo de cada teste, dentro do alvo de build.
fn workdir(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("cli-overrides").join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create the test work directory");
    dir
}

fn infer(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_camazotz"))
        .arg("infer")
        .arg(corpus("modbus"))
        .args(args)
        .output()
        .expect("run the camazotz binary")
}

fn path_str(path: &Path) -> &str {
    path.to_str().expect("test paths are UTF-8")
}

fn read(path: &Path) -> Spec {
    Spec::from_json(&std::fs::read_to_string(path).expect("read the spec")).expect("the spec parses")
}

fn rename_first_field(spec: &Spec, name: &str) -> Override {
    let message = spec
        .messages
        .iter()
        .find(|m| !m.fields.is_empty())
        .expect("a type with fields");
    Override {
        message: message.id.clone(),
        target: OverrideTarget::Offset {
            offset: message.fields[0].offset,
        },
        action: OverrideAction::Rename { name: name.to_owned() },
    }
}

#[test]
fn given_overrides_in_the_existing_output_when_infer_reruns_then_they_are_reapplied() {
    let dir = workdir("reapply");
    let out = dir.join("spec.json");
    assert!(infer(&["-o", path_str(&out)]).status.success());
    let mut spec = read(&out);
    let entry = rename_first_field(&spec, "operator_chosen");
    spec.overrides = vec![entry.clone()];
    std::fs::write(&out, spec.to_json().expect("serialize")).expect("write");

    let run = infer(&["-o", path_str(&out)]);
    assert!(run.status.success(), "{}", String::from_utf8_lossy(&run.stderr));
    let stdout = String::from_utf8_lossy(&run.stdout);
    assert!(stdout.contains("Overrides: 1 applied, 0 not matched"), "{stdout}");
    let again = read(&out);
    assert_eq!(again.overrides, vec![entry.clone()]);
    let message = again.messages.iter().find(|m| m.id == entry.message).expect("type");
    assert!(message.fields.iter().any(|f| f.name == "operator_chosen"));
}

#[test]
fn given_an_overrides_file_when_it_names_a_missing_type_then_infer_warns_and_succeeds() {
    let dir = workdir("orphan");
    let out = dir.join("spec.json");
    let source = dir.join("source.json");
    assert!(infer(&["-o", path_str(&source)]).status.success());
    let mut spec = read(&source);
    spec.overrides = vec![Override {
        message: "no-such-type".to_owned(),
        target: OverrideTarget::Offset { offset: 0 },
        action: OverrideAction::Rename { name: "x".to_owned() },
    }];
    std::fs::write(&source, spec.to_json().expect("serialize")).expect("write");

    let run = infer(&["--overrides", path_str(&source), "-o", path_str(&out)]);
    assert!(run.status.success(), "{}", String::from_utf8_lossy(&run.stderr));
    let stdout = String::from_utf8_lossy(&run.stdout);
    assert!(stdout.contains("Overrides: 0 applied, 1 not matched"), "{stdout}");
    assert_eq!(read(&out).overrides.len(), 1);
}

#[test]
fn given_an_invalid_existing_output_when_infer_runs_then_it_fails_with_a_hint() {
    let dir = workdir("invalid");
    let out = dir.join("spec.json");
    std::fs::write(&out, "not json").expect("write");
    let run = infer(&["-o", path_str(&out)]);
    assert!(!run.status.success());
    let stderr = String::from_utf8_lossy(&run.stderr);
    assert!(stderr.contains("--overrides"), "{stderr}");
}
