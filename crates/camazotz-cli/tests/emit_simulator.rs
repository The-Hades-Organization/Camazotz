//! `emit simulator` de ponta a ponta: infere o corpus, gera o crate, compila e roda com um gancho do usuário.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const WAIT: Duration = Duration::from_secs(30);

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("repository root")
}

fn workdir(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("emit-simulator").join(name);
    std::fs::remove_dir_all(&dir).ok(); // sobra de execução anterior; ausente é o caso comum
    std::fs::create_dir_all(&dir).expect("create the test work directory");
    dir
}

fn camazotz(args: &[&str]) {
    let output = Command::new(env!("CARGO_BIN_EXE_camazotz"))
        .args(args)
        .output()
        .expect("run camazotz");
    assert!(
        output.status.success(),
        "camazotz {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn emit(spec: &Path, capture: &Path, out: &Path) {
    camazotz(&[
        "emit",
        "simulator",
        "--spec",
        spec.to_str().unwrap(),
        "--recording",
        capture.to_str().unwrap(),
        "-o",
        out.to_str().unwrap(),
        "--name",
        "generated-device",
        "--camazotz-path",
        repo_root().to_str().unwrap(),
    ]);
}

#[test]
fn generated_crate_builds_runs_and_keeps_the_users_hooks_on_regeneration() {
    let dir = workdir("modbus");
    let capture = repo_root().join("corpus/modbus/capture.pcap");
    let spec = dir.join("spec.json");
    camazotz(&["infer", capture.to_str().unwrap(), "-o", spec.to_str().unwrap()]);
    let crate_dir = dir.join("crate");
    emit(&spec, &capture, &crate_dir);
    for file in [
        "Cargo.toml",
        "spec.json",
        "recording.jsonl",
        "src/main.rs",
        "src/handlers.rs",
        "src/hooks.rs",
        "README.md",
    ] {
        assert!(crate_dir.join(file).is_file(), "{file} was not generated");
    }

    // O usuário escreve o gancho: marca a abertura da sessão num arquivo.
    let marker = dir.join("opened.txt");
    let hooks = format!(
        "use crate::handlers::Handlers;\n\n#[derive(Default)]\npub struct Behavior;\n\n\
         impl Handlers for Behavior {{\n    fn session_opened(&self, opened: camazotz_sim::SessionOpened) {{\n        \
         std::fs::write({:?}, format!(\"opened {{}}\", opened.session)).unwrap();\n    }}\n}}\n",
        marker.to_str().unwrap()
    );
    std::fs::write(crate_dir.join("src/hooks.rs"), &hooks).unwrap();

    // Regerar não apaga o arquivo do usuário.
    emit(&spec, &capture, &crate_dir);
    assert_eq!(std::fs::read_to_string(crate_dir.join("src/hooks.rs")).unwrap(), hooks);

    let target = Path::new(env!("CARGO_TARGET_TMPDIR")).join("emit-simulator-target");
    let build = Command::new("cargo")
        .args(["build", "--offline", "--quiet"])
        .current_dir(&crate_dir)
        .env("CARGO_TARGET_DIR", &target)
        .env("RUSTFLAGS", "-D warnings")
        .output()
        .expect("run cargo build");
    assert!(build.status.success(), "{}", String::from_utf8_lossy(&build.stderr));

    let mut child = Command::new(target.join("debug/generated-device"))
        .args([
            "--listen",
            "127.0.0.1:0",
            "--log",
            dir.join("log.jsonl").to_str().unwrap(),
        ])
        .stderr(Stdio::piped())
        .spawn()
        .expect("start the generated simulator");
    let stderr = child.stderr.take().unwrap();
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            if let Some(rest) = line.strip_prefix("simulator listening on ") {
                sender
                    .send(rest.split_whitespace().next().unwrap_or_default().to_owned())
                    .ok();
            }
        }
    });
    let address = receiver.recv_timeout(WAIT);
    let outcome = address.map(|address| {
        let mut stream = TcpStream::connect(&address).expect("connect to the generated simulator");
        stream.write_all(&[0]).ok();
        stream.set_read_timeout(Some(Duration::from_millis(200))).ok();
        let mut sink = [0u8; 16];
        let _ = stream.read(&mut sink); // só dá tempo ao simulador; o conteúdo não importa
        let start = Instant::now();
        while !marker.exists() && start.elapsed() < WAIT {
            std::thread::sleep(Duration::from_millis(50));
        }
    });
    child.kill().expect("stop the generated simulator");
    child.wait().expect("reap the generated simulator");
    outcome.expect("the generated simulator did not announce its address");
    assert_eq!(std::fs::read_to_string(&marker).expect("the hook ran"), "opened 1");
}

#[test]
fn a_crate_name_that_is_not_an_identifier_is_refused() {
    let dir = workdir("bad-name");
    let capture = repo_root().join("corpus/modbus/capture.pcap");
    let spec = dir.join("spec.json");
    camazotz(&["infer", capture.to_str().unwrap(), "-o", spec.to_str().unwrap()]);
    let output = Command::new(env!("CARGO_BIN_EXE_camazotz"))
        .args([
            "emit",
            "simulator",
            "--spec",
            spec.to_str().unwrap(),
            "--recording",
            capture.to_str().unwrap(),
        ])
        .args(["-o", dir.join("out").to_str().unwrap(), "--name", "1 bad"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
}
