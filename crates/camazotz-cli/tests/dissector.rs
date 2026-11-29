//! `camazotz emit dissector` sobre o corpus público: o arquivo Lua gerado de Modbus/TCP, DNS (UDP) e `textrpc-real` é
//! comparado com um snapshot e tem a sintaxe conferida. Com `tshark` instalado, um teste ignorado por padrão carrega o
//! dissector sobre o pcap e confere que ele reconhece as mensagens.
//!
//! Para regravar os snapshots depois de uma mudança intencional no gerador: `UPDATE_SNAPSHOTS=1 cargo test --test dissector`.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct Case {
    name: &'static str,
    /// Captura do corpus, relativa à raiz do repositório.
    capture: &'static str,
    /// Opções que a especificação inferida não traz (a porta e o nome do `textrpc-real`).
    extra: &'static [&'static str],
}

const CASES: [Case; 3] = [
    Case {
        name: "modbus",
        capture: "corpus/modbus/capture.pcap",
        extra: &[],
    },
    Case {
        name: "dns",
        capture: "corpus/dns/capture.pcap",
        extra: &[],
    },
    Case {
        name: "textrpc-real",
        capture: "corpus/textrpc-real/single-session.cmzrelay",
        extra: &["--port", "7401", "--name", "textrpc-real"],
    },
];

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Diretório próprio de cada teste: os testes rodam em paralelo e gravam arquivos de mesmo nome.
fn workdir(scope: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("dissector-e2e").join(scope);
    std::fs::create_dir_all(&dir).expect("create the test work directory");
    dir
}

fn text(path: &Path) -> &str {
    path.to_str().expect("test paths are UTF-8")
}

fn camazotz(args: &[&str]) -> Output {
    let output = Command::new(env!("CARGO_BIN_EXE_camazotz"))
        .args(args)
        .output()
        .expect("run the camazotz binary");
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    output
}

/// Infere a especificação da captura e gera o dissector; devolve o caminho do `.lua`.
fn generate(case: &Case, scope: &str) -> PathBuf {
    let capture = root().join(case.capture);
    let spec = workdir(scope).join(format!("{}.json", case.name));
    let lua = workdir(scope).join(format!("{}.lua", case.name));
    camazotz(&["infer", text(&capture), "-o", text(&spec)]);
    let mut args = vec!["emit", "dissector", "--spec", text(&spec), "--capture", text(&capture)];
    args.extend_from_slice(case.extra);
    args.extend_from_slice(&["-o", text(&lua)]);
    camazotz(&args);
    lua
}

fn snapshot_path(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/snapshots/dissector")
        .join(format!("{name}.lua"))
}

#[test]
fn the_generated_dissectors_match_their_snapshots() {
    for case in &CASES {
        let generated = std::fs::read_to_string(generate(case, "snapshot")).expect("read the dissector");
        let snapshot = snapshot_path(case.name);
        if std::env::var_os("UPDATE_SNAPSHOTS").is_some() {
            std::fs::create_dir_all(snapshot.parent().expect("has a parent")).expect("create the snapshot directory");
            std::fs::write(&snapshot, &generated).expect("write the snapshot");
        }
        let expected = std::fs::read_to_string(&snapshot).expect("read the snapshot (UPDATE_SNAPSHOTS=1 creates it)");
        assert!(
            generated == expected,
            "{}: the dissector differs from its snapshot",
            case.name
        );
    }
}

#[test]
fn the_generated_dissectors_parse_as_lua() {
    if Command::new("luac").arg("-v").output().is_err() {
        eprintln!("`luac` is not installed: skipping");
        return;
    }
    for case in &CASES {
        let lua = generate(case, "parse");
        let output = Command::new("luac").arg("-p").arg(&lua).output().expect("run luac");
        assert!(
            output.status.success(),
            "{}: {}",
            case.name,
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn a_specification_without_port_is_refused_with_a_hint() {
    let capture = root().join("corpus/textrpc-real/single-session.cmzrelay");
    let spec = workdir("no-port").join("no-port.json");
    camazotz(&["infer", text(&capture), "-o", text(&spec)]);
    let output = Command::new(env!("CARGO_BIN_EXE_camazotz"))
        .args(["emit", "dissector", "--spec", text(&spec)])
        .output()
        .expect("run the camazotz binary");
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("--port"));
}

/// Carrega o dissector no `tshark` e conta as mensagens que ele reconhece; precisa do `tshark` instalado.
#[test]
#[ignore = "needs tshark installed"]
fn tshark_recognises_the_messages_of_the_modbus_capture() {
    let lua = generate(&CASES[0], "tshark");
    let capture = root().join(CASES[0].capture);
    let output = Command::new("tshark")
        .args([
            "-X",
            &format!("lua_script:{}", text(&lua)),
            "-r",
            text(&capture),
            "-Y",
            "unnamed",
            "-T",
            "fields",
            "-e",
            "unnamed.type",
        ])
        .output()
        .expect("run tshark");
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let recognised = String::from_utf8_lossy(&output.stdout);
    let known = recognised
        .lines()
        .filter(|line| !line.is_empty() && !line.contains("unknown"))
        .count();
    assert!(known > 0, "tshark recognised no message:\n{recognised}");
}
