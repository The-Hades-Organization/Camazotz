//! `emit simulator` de ponta a ponta: infere o corpus, gera o crate, compila e roda com um gancho do usuário.

use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use camazotz_sim::{Reply, score_peer_replies};
use camazotz_spec::Spec;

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

/// Como uma mensagem do dispositivo termina no fio, por corpus: sem isso a leitura dependeria do instante em que os
/// bytes chegam, e uma mensagem espontânea tomaria o lugar de uma resposta.
#[derive(Clone, Copy)]
enum Wire {
    /// TCP, uma mensagem por linha.
    Lines,
    /// TCP, tamanho em dois bytes no offset 4.
    LengthAtFour,
    /// UDP, uma mensagem por datagrama.
    Datagrams,
}

/// Quanto esperar por uma mensagem gravada antes de dá-la como não enviada.
const SILENCE: Duration = Duration::from_secs(2);

enum Link {
    Stream(BufReader<TcpStream>),
    Datagram(UdpSocket),
}

impl Link {
    fn connect(address: &str, wire: Wire) -> Self {
        if matches!(wire, Wire::Datagrams) {
            let socket = UdpSocket::bind("127.0.0.1:0").expect("bind a local socket");
            socket.connect(address).expect("address the simulator");
            socket.set_read_timeout(Some(SILENCE)).expect("set the read timeout");
            return Self::Datagram(socket);
        }
        let stream = TcpStream::connect(address).expect("connect to the simulator");
        stream.set_read_timeout(Some(SILENCE)).expect("set the read timeout");
        Self::Stream(BufReader::new(stream))
    }

    fn send(&mut self, bytes: &[u8]) {
        match self {
            Self::Stream(reader) => reader.get_mut().write_all(bytes).expect("send a recorded request"),
            Self::Datagram(socket) => {
                socket.send(bytes).expect("send a recorded request");
            }
        }
    }

    fn receive(&mut self, wire: Wire) -> std::io::Result<Vec<u8>> {
        match self {
            Self::Datagram(socket) => {
                let mut buffer = vec![0; 65_536];
                let length = socket.recv(&mut buffer)?;
                buffer.truncate(length);
                Ok(buffer)
            }
            Self::Stream(reader) if matches!(wire, Wire::LengthAtFour) => {
                let mut message = vec![0; 6];
                reader.read_exact(&mut message)?;
                let length = usize::from(u16::from_be_bytes([message[4], message[5]]));
                message.resize(6 + length, 0);
                reader.read_exact(&mut message[6..])?;
                Ok(message)
            }
            Self::Stream(reader) => {
                let mut message = Vec::new();
                reader.read_until(b'\n', &mut message)?;
                if message.ends_with(b"\n") {
                    Ok(message)
                } else {
                    Err(std::io::ErrorKind::UnexpectedEof.into())
                }
            }
        }
    }
}

/// A conversa gravada, alinhada por mensagem do dispositivo: o último pedido antes dela e a resposta, gravada ou vinda
/// do simulador.
struct Conversation {
    requests: Vec<Vec<u8>>,
    replies: Vec<Reply>,
}

fn from_hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hexadecimal bytes"))
        .collect()
}

/// Reproduz a gravação embutida no crate: manda cada mensagem do cliente e, no lugar de cada mensagem do dispositivo,
/// lê uma do simulador (`None`: devolve a própria gravação, sem simulador).
fn replay(recording: &str, mut link: Option<(Link, Wire)>) -> Conversation {
    let mut conversation = Conversation {
        requests: Vec::new(),
        replies: Vec::new(),
    };
    let mut request = Vec::new();
    for line in recording.lines().filter(|line| !line.trim().is_empty()) {
        let entry: serde_json::Value = serde_json::from_str(line).expect("a JSON line");
        let bytes = from_hex(entry["hex"].as_str().expect("the message bytes"));
        match entry["direction"].as_str().expect("the message direction") {
            "client_to_device" => {
                if let Some((link, _)) = &mut link {
                    link.send(&bytes);
                }
                request = bytes;
            }
            "device_to_client" => {
                let reply = match &mut link {
                    None => Reply::Message(bytes),
                    Some((link, wire)) => match link.receive(*wire) {
                        Ok(message) => Reply::Message(message),
                        Err(err) if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => Reply::Silent,
                        Err(err) => panic!("read from the simulator: {err}"),
                    },
                };
                conversation.requests.push(request.clone());
                conversation.replies.push(reply);
            }
            other => panic!("unknown direction {other:?}"),
        }
    }
    conversation
}

/// Um processo novo por reprodução, porque escritas mudam o estado do dispositivo.
fn converse(recording: &str, running: &Running, wire: Wire) -> Conversation {
    replay(recording, Some((Link::connect(&running.address, wire), wire)))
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
    // TCP texto, TCP binário e UDP; um crate por vez.
    let corpora = [
        ("jsonline", Wire::Lines),
        ("modbus", Wire::LengthAtFour),
        ("mgmtudp", Wire::Datagrams),
    ];
    for (corpus, wire) in corpora {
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

        let recording = std::fs::read_to_string(crate_dir.join("recording.jsonl")).expect("the built-in recording");
        let expected = converse(&recording, &simulate(&spec, &capture), wire);
        let mut command = Command::new(&binary);
        command.args(RUN_FLAGS);
        let generated = converse(&recording, &Running::start(command), wire);
        assert_eq!(generated.replies, expected.replies, "{corpus}");

        let spec = Spec::from_json(&std::fs::read_to_string(&spec).unwrap()).expect("a specification");
        let recorded = replay(&recording, None);
        let report = score_peer_replies(&spec, &recorded.requests, &recorded.replies, &generated.replies, false);
        let levels = serde_json::to_value(&report.total).expect("serializable levels");
        // Escrita direta no stderr não é capturada pelo libtest: os números ficam no log da execução.
        writeln!(std::io::stderr(), "emit simulator fidelity {corpus}: {levels}").expect("write the measured levels");
    }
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
