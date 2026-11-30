//! `infer --label`, resumo com as ações, `mark` sem relay e `capture` sem a feature `live`.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use camazotz_capture::{DeviceRole, Direction, Mark, Record, RecordingWriter};
use camazotz_spec::Spec;

const EXCHANGES_PER_ACTION: u64 = 8;

fn workdir(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("cli-labels").join(name);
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

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Gravação sintética de um relay: duas ações, cada uma com a sua troca de linhas ASCII.
fn labelled_recording(path: &Path) {
    let mut writer = RecordingWriter::new(Vec::new(), DeviceRole::Server).expect("writer");
    let mut clock = 1_000u64;
    let mut tick = || {
        clock += 1_000;
        clock
    };
    let plan = [("alpha", "PING", "PONG"), ("beta", "SET", "DONE")];
    for (action, request, reply) in plan {
        writer
            .write_mark(&Mark {
                timestamp_ns: tick(),
                action: Some(action.to_string()),
            })
            .expect("mark");
        for n in 0..EXCHANGES_PER_ACTION {
            for (direction, word) in [(Direction::ToDevice, request), (Direction::FromDevice, reply)] {
                writer
                    .write_record(&Record {
                        session: 1,
                        timestamp_ns: tick(),
                        direction,
                        payload: format!("{word} {n}\n").into_bytes(),
                    })
                    .expect("record");
            }
        }
    }
    std::fs::write(path, writer.into_inner()).expect("write recording");
}

fn infer(recording: &Path, spec: &Path, extra: &[&str]) -> Output {
    let mut args = vec!["infer", as_str(recording), "-o", as_str(spec)];
    args.extend_from_slice(extra);
    camazotz(&args)
}

#[test]
fn given_a_labelled_recording_when_inferred_then_the_summary_lists_the_actions() {
    let dir = workdir("summary");
    let recording = dir.join("session.cmzrelay");
    let spec_path = dir.join("spec.json");
    labelled_recording(&recording);

    let out = infer(&recording, &spec_path, &[]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let stdout = text(&out.stdout);
    assert!(stdout.contains("Actions: alpha, beta"), "{stdout}");
}

#[test]
fn given_a_label_when_inferred_then_only_that_action_feeds_the_specification() {
    let dir = workdir("filtered");
    let recording = dir.join("session.cmzrelay");
    let spec_path = dir.join("spec.json");
    labelled_recording(&recording);

    let out = infer(&recording, &spec_path, &["--label", "alpha"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let json = std::fs::read_to_string(&spec_path).expect("spec file");
    let spec = Spec::from_json(&json).expect("the spec loads");
    assert!(!spec.actions.is_empty(), "the types carry their actions");
    for entry in &spec.actions {
        assert_eq!(entry.actions, ["alpha"], "{}", entry.message);
    }
    assert_eq!(spec.actions.len(), spec.messages.len(), "only the alpha types exist");
}

#[test]
fn given_an_unknown_label_when_inferred_then_it_fails_and_lists_the_recorded_actions() {
    let dir = workdir("unknown");
    let recording = dir.join("session.cmzrelay");
    labelled_recording(&recording);

    let out = infer(&recording, &dir.join("spec.json"), &["--label", "missing"]);
    assert!(!out.status.success());
    let stderr = text(&out.stderr);
    assert!(stderr.contains("missing"), "{stderr}");
    assert!(stderr.contains("alpha, beta"), "{stderr}");
}

#[test]
fn given_a_label_on_a_pcap_when_inferred_then_it_is_a_usage_error() {
    let dir = workdir("pcap-label");
    let pcap = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/modbus/capture.pcap");

    let out = infer(&pcap, &dir.join("spec.json"), &["--label", "alpha"]);
    assert!(!out.status.success());
    assert!(text(&out.stderr).contains("relay recording"), "{}", text(&out.stderr));
}

#[test]
fn given_a_label_and_decryption_when_inferred_then_it_is_a_usage_error() {
    let dir = workdir("label-decrypt");
    let recording = dir.join("session.cmzrelay");
    labelled_recording(&recording);

    let out = infer(
        &recording,
        &dir.join("spec.json"),
        &["--label", "alpha", "--decrypt-plugin", "/nonexistent/plugin"],
    );
    assert_eq!(out.status.code(), Some(2), "{}", text(&out.stderr));
    assert!(
        text(&out.stderr).contains("--label cannot be combined with decryption"),
        "{}",
        text(&out.stderr)
    );
    assert!(!dir.join("spec.json").exists());
}

#[test]
fn given_no_relay_listening_when_marking_then_it_fails_without_creating_a_socket() {
    let dir = workdir("mark-offline");
    let socket = dir.join("absent.sock");

    let out = camazotz(&["mark", "login", "--control", as_str(&socket)]);
    assert!(!out.status.success());
    assert!(!socket.exists());
}

#[cfg(not(feature = "live"))]
#[test]
fn given_the_live_feature_is_off_when_capturing_then_the_error_explains_how_to_enable_it() {
    let dir = workdir("capture-off");
    let output = dir.join("out.pcapng");

    let out = camazotz(&["capture", "--interface", "lo", "-o", as_str(&output)]);
    assert!(!out.status.success());
    assert!(text(&out.stderr).contains("--features live"), "{}", text(&out.stderr));
    assert!(!output.exists(), "no file is created when the feature is off");
}
