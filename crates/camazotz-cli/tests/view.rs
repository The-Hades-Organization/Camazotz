//! `view --plain` sobre o corpus público: tipo casado, hexadecimal com letras de classe e tabela de campos.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn corpus(protocol: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../corpus")
        .join(protocol)
        .join("capture.pcap")
}

fn workdir(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("cli-view").join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create the test work directory");
    dir
}

fn camazotz(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_camazotz"))
        .args(args)
        .output()
        .expect("run the camazotz binary")
}

// `case` separa o diretório de cada teste: os testes rodam em paralelo e `workdir` apaga o que encontra.
fn view(case: &str, protocol: &str, extra: &[&str]) -> (Output, String) {
    let dir = workdir(case);
    let spec = dir.join("spec.json");
    let capture = corpus(protocol);
    let inferred = camazotz(&["infer", capture.to_str().unwrap(), "-o", spec.to_str().unwrap()]);
    assert!(
        inferred.status.success(),
        "{}",
        String::from_utf8_lossy(&inferred.stderr)
    );
    let mut args = vec![
        "view",
        "--spec",
        spec.to_str().unwrap(),
        capture.to_str().unwrap(),
        "--plain",
    ];
    args.extend_from_slice(extra);
    let output = camazotz(&args);
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    (output, text)
}

#[test]
fn given_the_modbus_corpus_when_viewed_plain_then_messages_show_type_hex_letters_and_fields() {
    let (output, text) = view("plain", "modbus", &["--color", "never"]);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert!(text.contains("Message 1:"), "{text}");
    assert!(text.contains("0000  "), "{text}");
    assert!(text.contains("Legend:"), "{text}");
    assert!(text.contains("constant") || text.contains("counter"), "{text}");
    assert!(!text.contains('\x1b'));
}

#[test]
fn given_the_textrpc_corpus_when_viewed_with_always_color_then_ansi_codes_appear() {
    let (output, text) = view("color", "textrpc", &["--color", "always", "--samples", "1"]);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert!(text.contains('\x1b'), "{text}");
}

#[test]
fn given_a_message_number_when_viewed_then_only_that_message_is_shown() {
    let (output, text) = view("message", "modbus", &["--message", "2", "--color", "never"]);
    assert!(output.status.success());
    assert_eq!(text.matches("Message ").count(), 1, "{text}");
    assert!(text.contains("Message 2:"));
}

#[test]
fn given_an_unknown_type_when_viewed_then_it_is_a_usage_error() {
    let (output, _) = view("unknown-type", "modbus", &["--type", "no-such-type"]);
    assert_eq!(output.status.code(), Some(2));
}
