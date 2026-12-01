//! `emit simulator` de ponta a ponta: infere o corpus, gera o crate, compila e roda com um gancho do usuário.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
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
    emit_named(spec, capture, out, "generated-device", &[]);
}

fn emit_named(spec: &Path, capture: &Path, out: &Path, name: &str, extra: &[&str]) {
    let root = repo_root();
    let mut args = vec![
        "emit",
        "simulator",
        "--spec",
        spec.to_str().unwrap(),
        "--recording",
        capture.to_str().unwrap(),
        "-o",
        out.to_str().unwrap(),
        "--name",
        name,
        "--camazotz-path",
        root.to_str().unwrap(),
    ];
    args.extend_from_slice(extra);
    camazotz(&args);
}

/// Compila o crate gerado no alvo comum aos testes e devolve o executável.
fn build(crate_dir: &Path, name: &str) -> PathBuf {
    let target = Path::new(env!("CARGO_TARGET_TMPDIR")).join("emit-simulator-target");
    let build = Command::new("cargo")
        .args(["build", "--offline", "--quiet"])
        .current_dir(crate_dir)
        .env("CARGO_TARGET_DIR", &target)
        .env("RUSTFLAGS", "-D warnings")
        .output()
        .expect("run cargo build");
    assert!(build.status.success(), "{}", String::from_utf8_lossy(&build.stderr));
    target.join("debug").join(name)
}

/// Um simulador no ar; encerrado ao sair de escopo, mesmo quando o teste falha.
struct Running {
    child: Child,
    address: String,
}

impl Running {
    fn start(mut command: Command) -> Self {
        let mut child = command
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("start the simulator");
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
        let mut running = Self {
            child,
            address: String::new(),
        };
        running.address = receiver
            .recv_timeout(WAIT)
            .expect("the simulator announced its address");
        running
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.child.kill().ok(); // já pode ter saído
        self.child.wait().ok();
    }
}

const RUN_FLAGS: [&str; 6] = ["--listen", "127.0.0.1:0", "--timing", "none", "--seed", "1"];

fn simulate(spec: &Path, capture: &Path) -> Running {
    let mut command = Command::new(env!("CARGO_BIN_EXE_camazotz"));
    command
        .arg("simulate")
        .arg("--spec")
        .arg(spec)
        .arg("--recording")
        .arg(capture)
        .args(RUN_FLAGS);
    Running::start(command)
}

/// Níveis medidos entre um `camazotz simulate` de referência e o candidato. Cada medida usa processos novos, porque
/// escritas mudam o estado do dispositivo.
fn levels_against_simulate(spec: &Path, capture: &Path, candidate: Running) -> serde_json::Value {
    let reference = simulate(spec, capture);
    let output = Command::new(env!("CARGO_BIN_EXE_camazotz"))
        .arg("fidelity")
        .arg("--spec")
        .arg(spec)
        .arg(capture)
        .args(["--a", &reference.address, "--b", &candidate.address, "--json"])
        .output()
        .expect("run camazotz fidelity");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|err| panic!("{err}: {}", String::from_utf8_lossy(&output.stderr)));
    without_samples(report)
}

/// As amostras de divergência levam valores do relógio de cada execução; o resto do relatório é determinístico.
fn without_samples(value: serde_json::Value) -> serde_json::Value {
    use serde_json::Value;
    match value {
        Value::Object(map) => Value::Object(
            map.into_iter()
                .filter(|(key, _)| key != "divergences")
                .map(|(key, value)| (key, without_samples(value)))
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.into_iter().map(without_samples).collect()),
        other => other,
    }
}

/// Os blocos de opção do `--help` (um por flag), sem os das fontes, que no executável gerado são opcionais.
fn option_blocks(help: &str) -> Vec<String> {
    let (_, options) = help.split_once("Options:\n").expect("an options section");
    let mut blocks: Vec<String> = Vec::new();
    for line in options.lines() {
        if line.trim_start().starts_with('-') {
            blocks.push(String::new());
        }
        let block = blocks.last_mut().expect("the section starts with a flag");
        block.push_str(line.trim_end());
        block.push('\n');
    }
    blocks
}

fn is_source(block: &str) -> bool {
    let flag = block.split_whitespace().next().unwrap_or_default();
    flag == "--spec" || flag == "--recording"
}

fn help(mut command: Command) -> String {
    let output = command.arg("--help").output().expect("run --help");
    assert!(output.status.success());
    String::from_utf8(output.stdout).expect("UTF-8 help")
}

#[test]
fn generated_crates_match_simulate_in_options_and_fidelity() {
    let mut measured = String::new();
    // TCP texto, TCP binário e UDP; um crate por vez.
    for corpus in ["jsonline", "modbus", "mgmtudp"] {
        let dir = workdir(&format!("parity-{corpus}"));
        let capture = repo_root().join(format!("corpus/{corpus}/capture.pcap"));
        let spec = dir.join("spec.json");
        camazotz(&["infer", capture.to_str().unwrap(), "-o", spec.to_str().unwrap()]);
        let name = format!("device-{corpus}");
        let crate_dir = dir.join("crate");
        emit_named(&spec, &capture, &crate_dir, &name, &[]);
        let binary = build(&crate_dir, &name);

        let mut simulate_help = Command::new(env!("CARGO_BIN_EXE_camazotz"));
        simulate_help.arg("simulate");
        let expected = option_blocks(&help(simulate_help));
        let generated = option_blocks(&help(Command::new(&binary)));
        assert_eq!(generated.iter().filter(|block| is_source(block)).count(), 2);
        let others = |blocks: Vec<String>| blocks.into_iter().filter(|b| !is_source(b)).collect::<Vec<_>>();
        assert_eq!(others(generated), others(expected));

        let expected = levels_against_simulate(&spec, &capture, simulate(&spec, &capture));
        let mut command = Command::new(&binary);
        command.args(RUN_FLAGS);
        let generated = levels_against_simulate(&spec, &capture, Running::start(command));
        assert_eq!(generated, expected, "{corpus}");
        measured.push_str(&format!("{corpus}: {generated}\n"));
    }
    std::fs::write(
        Path::new(env!("CARGO_TARGET_TMPDIR")).join("emit-simulator-fidelity.txt"),
        measured,
    )
    .expect("write the measured levels");
}

#[test]
fn a_built_in_manifest_of_two_channels_only_matters_with_a_recording_file() {
    let dir = workdir("manifest");
    let capture = repo_root().join("corpus/modbus/capture.pcap");
    let spec = dir.join("spec.json");
    camazotz(&["infer", capture.to_str().unwrap(), "-o", spec.to_str().unwrap()]);
    let manifest = dir.join("manifest.toml");
    let channel = |name: &str, port: u16| {
        format!(
            "[[channel]]\nname = \"{name}\"\nrole = \"server\"\ntransport = \"tcp\"\nport = {port}\n\
             expected_level = \"N1\"\n"
        )
    };
    let port = serde_json::from_str::<serde_json::Value>(&std::fs::read_to_string(&spec).unwrap()).unwrap()["protocol"]
        ["port"]
        .as_u64()
        .and_then(|port| u16::try_from(port).ok())
        .expect("the corpus has one service port");
    let text = format!(
        "id = \"target-01\"\n{}{}",
        channel("bus", port),
        channel("other", port - 1)
    );
    std::fs::write(&manifest, &text).unwrap();
    let crate_dir = dir.join("crate");
    let extra = ["--manifest", manifest.to_str().unwrap(), "--channel", "bus"];
    emit_named(&spec, &capture, &crate_dir, "device-manifest", &extra);
    assert_eq!(std::fs::read_to_string(crate_dir.join("manifest.toml")).unwrap(), text);
    let binary = build(&crate_dir, "device-manifest");

    let mut built_in = Command::new(&binary);
    built_in.args(RUN_FLAGS);
    drop(Running::start(built_in));

    let mut from_file = Command::new(&binary);
    from_file
        .args(RUN_FLAGS)
        .arg("--recording")
        .arg(&capture)
        .args(["--channel", "bus"]);
    drop(Running::start(from_file));

    let output = Command::new(&binary)
        .args(RUN_FLAGS)
        .arg("--recording")
        .arg(&capture)
        .output()
        .expect("run the generated simulator");
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("--channel"));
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

    let binary = build(&crate_dir, "generated-device");

    let mut child = Command::new(binary)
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
