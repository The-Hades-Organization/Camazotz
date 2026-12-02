//! `emit simulator` de ponta a ponta: infere o corpus, gera o crate, compila e roda com um gancho do usuário.

use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, MutexGuard, mpsc};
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

/// Os testes rodam em paralelo, mas cada crate gerado compila sozinho no alvo comum: vários linkers ao mesmo tempo
/// esgotam disco e memória do runner (`ld` morre com Bus error).
static COMPILING: Mutex<()> = Mutex::new(());

fn one_build_at_a_time() -> MutexGuard<'static, ()> {
    // Um teste que falhou segurando a trava não impede os demais de compilar.
    COMPILING.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Compila o crate gerado no alvo comum aos testes e devolve o executável.
fn build(crate_dir: &Path, name: &str) -> PathBuf {
    let _turn = one_build_at_a_time();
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
    stderr: mpsc::Receiver<String>,
    /// Linhas do stderr já lidas.
    seen: Vec<String>,
}

impl Running {
    fn spawn(mut command: Command) -> Self {
        let mut child = command
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("start the simulator");
        let pipe = child.stderr.take().unwrap();
        let (sender, stderr) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(pipe).lines().map_while(Result::ok) {
                // O receptor some quando o teste acaba; o stderr continua sendo drenado.
                sender.send(line).ok();
            }
        });
        Self {
            child,
            address: String::new(),
            stderr,
            seen: Vec::new(),
        }
    }

    fn start(command: Command) -> Self {
        let mut running = Self::spawn(command);
        let line = running.wait_line("simulator listening on ");
        running.address = announced(&line);
        running
    }

    /// A primeira linha do stderr, já lida ou por vir, que contém `needle`.
    fn wait_line(&mut self, needle: &str) -> String {
        if let Some(line) = self.seen.iter().find(|line| line.contains(needle)) {
            return line.clone();
        }
        let deadline = Instant::now() + WAIT;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let line = self
                .stderr
                .recv_timeout(left)
                .unwrap_or_else(|err| panic!("no line with {needle:?} ({err}): {:#?}", self.seen));
            self.seen.push(line.clone());
            if line.contains(needle) {
                return line;
            }
        }
    }

    /// O mesmo processo, visto pelo canal `name`.
    fn select(&mut self, name: &str) -> &Self {
        let line = self.wait_line(&format!(", channel {name})"));
        self.address = announced(&line);
        self
    }

    /// Manda Ctrl-C e espera o fim: código de saída e o stderr inteiro.
    #[cfg(unix)]
    fn interrupt(mut self) -> (Option<i32>, String) {
        let sent = Command::new("kill")
            .args(["-INT", &self.child.id().to_string()])
            .status()
            .expect("send Ctrl-C");
        assert!(sent.success());
        let deadline = Instant::now() + WAIT;
        let status = loop {
            if let Some(status) = self.child.try_wait().expect("poll the simulator") {
                break status;
            }
            assert!(Instant::now() < deadline, "the simulator ignored Ctrl-C");
            std::thread::sleep(Duration::from_millis(50));
        };
        // O processo saiu: o leitor chega ao fim do stderr e solta o canal.
        while let Ok(line) = self.stderr.recv_timeout(WAIT) {
            self.seen.push(line);
        }
        (status.code(), self.seen.join("\n"))
    }
}

/// O endereço na linha "simulator listening on ADDR (...)".
fn announced(line: &str) -> String {
    let (_, rest) = line.split_once("simulator listening on ").expect("a listening line");
    rest.split_whitespace().next().expect("an address").to_owned()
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

/// Os níveis das respostas de um simulador contra a gravação.
fn levels(spec: &Path, recording: &str, got: &Conversation) -> serde_json::Value {
    let spec = Spec::from_json(&std::fs::read_to_string(spec).unwrap()).expect("a specification");
    let recorded = replay(recording, None);
    let report = score_peer_replies(&spec, &recorded.requests, &recorded.replies, &got.replies, false);
    serde_json::to_value(report.total).expect("serializable levels")
}

fn log_levels(label: &str, levels: &serde_json::Value) {
    // Escrita direta no stderr não é capturada pelo libtest: os números ficam no log da execução.
    writeln!(std::io::stderr(), "emit simulator fidelity {label}: {levels}").expect("write the measured levels");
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

        let levels = levels(&spec, &recording, &generated);
        log_levels(corpus, &levels);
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

/// Um canal do executável de vários canais: nome no manifesto, corpus de onde vem e como as mensagens terminam.
const CHANNELS: [(&str, &str, Wire); 2] = [
    ("lines", "jsonline", Wire::Lines),
    ("frames", "modbus", Wire::LengthAtFour),
];

/// As fontes e o manifesto de um executável com os canais de [`CHANNELS`].
struct Channels {
    dir: PathBuf,
}

impl Channels {
    fn prepare(name: &str) -> Self {
        let dir = workdir(name);
        let mut manifest = "id = \"target-01\"\n".to_owned();
        for (channel, corpus, _) in CHANNELS {
            let spec = dir.join(format!("{channel}.json"));
            let capture = capture(corpus);
            camazotz(&["infer", capture.to_str().unwrap(), "-o", spec.to_str().unwrap()]);
            let text = std::fs::read_to_string(&spec).unwrap();
            let port = serde_json::from_str::<serde_json::Value>(&text).unwrap()["protocol"]["port"]
                .as_u64()
                .expect("the corpus has one service port");
            manifest.push_str(&format!(
                "[[channel]]\nname = \"{channel}\"\nrole = \"server\"\ntransport = \"tcp\"\nport = {port}\n\
                 expected_level = \"N1\"\n"
            ));
        }
        std::fs::write(dir.join("manifest.toml"), manifest).unwrap();
        Self { dir }
    }

    fn spec(&self, channel: &str) -> PathBuf {
        self.dir.join(format!("{channel}.json"))
    }

    fn crate_dir(&self) -> PathBuf {
        self.dir.join("crate")
    }

    fn emit(&self, name: &str) {
        let mut args: Vec<String> = ["emit", "simulator", "--name", name, "--camazotz-path"]
            .map(str::to_owned)
            .to_vec();
        let mut push = |value: &Path| args.push(value.to_str().unwrap().to_owned());
        push(&repo_root());
        for (flag, value) in [("--manifest", self.dir.join("manifest.toml")), ("-o", self.crate_dir())] {
            push(Path::new(flag));
            push(&value);
        }
        for (channel, corpus, _) in CHANNELS {
            args.extend([
                "--spec".to_owned(),
                format!("{channel}={}", self.spec(channel).display()),
            ]);
            args.extend([
                "--recording".to_owned(),
                format!("{channel}={}", capture(corpus).display()),
            ]);
        }
        camazotz(&args.iter().map(String::as_str).collect::<Vec<_>>());
    }

    fn recording(&self, channel: &str) -> String {
        std::fs::read_to_string(self.crate_dir().join(format!("channels/{channel}/recording.jsonl")))
            .expect("the built-in recording")
    }
}

fn capture(corpus: &str) -> PathBuf {
    repo_root().join(format!("corpus/{corpus}/capture.pcap"))
}

/// O executável com os dois canais em portas livres.
fn both_channels(binary: &Path) -> Command {
    let mut command = Command::new(binary);
    command.args(["--timing", "none", "--seed", "1"]);
    for (channel, ..) in CHANNELS {
        command.args(["--listen", &format!("{channel}=127.0.0.1:0")]);
    }
    command
}

#[test]
fn one_executable_serves_every_manifest_channel_with_the_fidelity_of_simulate() {
    let channels = Channels::prepare("channels");
    channels.emit("device-channels");
    let binary = build(&channels.crate_dir(), "device-channels");

    let mut running = Running::spawn(both_channels(&binary));
    for (channel, corpus, wire) in CHANNELS {
        let recording = channels.recording(channel);
        let spec = channels.spec(channel);
        let expected = converse(&recording, &simulate(&spec, &capture(corpus)), wire);
        let generated = converse(&recording, running.select(channel), wire);
        assert_eq!(generated.replies, expected.replies, "{channel}");
        let measured = levels(&spec, &recording, &generated);
        assert_eq!(measured, levels(&spec, &recording, &expected), "{channel}");
        log_levels(&format!("channel {channel} ({corpus})"), &measured);
    }
}

#[test]
fn channel_serves_only_that_channel_and_listen_moves_it() {
    let channels = Channels::prepare("one-channel");
    channels.emit("device-one-channel");
    let binary = build(&channels.crate_dir(), "device-one-channel");

    let mut command = Command::new(&binary);
    command.args(RUN_FLAGS).args(["--channel", "frames"]);
    let mut running = Running::spawn(command);
    let recording = channels.recording("frames");
    let expected = converse(
        &recording,
        &simulate(&channels.spec("frames"), &capture("modbus")),
        Wire::LengthAtFour,
    );
    let generated = converse(&recording, running.select("frames"), Wire::LengthAtFour);
    assert_eq!(generated.replies, expected.replies);
    assert!(running.address.starts_with("127.0.0.1:"));
    #[cfg(unix)]
    {
        let (code, stderr) = running.interrupt();
        assert_eq!(code, Some(0), "{stderr}");
        assert_eq!(stderr.matches("simulator listening on ").count(), 1, "{stderr}");
    }
}

#[cfg(unix)]
#[test]
fn a_channel_that_cannot_bind_does_not_stop_the_other_one() {
    let channels = Channels::prepare("busy-port");
    channels.emit("device-busy-port");
    let binary = build(&channels.crate_dir(), "device-busy-port");
    let taken = std::net::TcpListener::bind("127.0.0.1:0").expect("occupy a port");
    let busy = taken.local_addr().unwrap();

    let mut command = Command::new(&binary);
    command
        .args([
            "--timing",
            "none",
            "--seed",
            "1",
            "--listen",
            "lines=127.0.0.1:0",
            "--listen",
        ])
        .arg(format!("frames={busy}"));
    let mut running = Running::spawn(command);
    running.wait_line("channel `frames` stopped: ");
    let recording = channels.recording("lines");
    let expected = converse(
        &recording,
        &simulate(&channels.spec("lines"), &capture("jsonline")),
        Wire::Lines,
    );
    let generated = converse(&recording, running.select("lines"), Wire::Lines);
    assert_eq!(generated.replies, expected.replies);
    let (code, stderr) = running.interrupt();
    assert_eq!(code, Some(1), "{stderr}");
    assert!(stderr.contains("error: channel `frames`: "), "{stderr}");
    assert!(!stderr.contains("error: channel `lines`"), "{stderr}");
}

/// Na inferência de `jsonline`, um só tipo de resposta atende todos os pedidos, e `get_config` é o primeiro deles na spec.
#[test]
fn a_shared_reply_calls_the_hook_of_each_request_and_channel_hooks_survive_regeneration() {
    let channels = Channels::prepare("dispatch");
    channels.emit("device-dispatch");
    let method = |name: &str| {
        format!(
            "    fn to_device_key_{name}_respond(&self, call: &camazotz_sim::Call<'_>, \
             edit: &mut camazotz_sim::ReplyEdit) {{\n        \
             edit.replace_all(format!(\"{name} {{}}\\n\", call.request_type().unwrap_or(\"?\")).into_bytes());\n    }}\n"
        )
    };
    let hooks = format!(
        "use crate::handlers::lines::Handlers;\n\n#[derive(Default)]\npub struct Behavior;\n\n\
         impl Handlers for Behavior {{\n{}{}}}\n",
        method("get_config"),
        method("get_version")
    );
    let path = channels.crate_dir().join("src/hooks/lines.rs");
    std::fs::write(&path, &hooks).unwrap();
    channels.emit("device-dispatch");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), hooks);
    let binary = build(&channels.crate_dir(), "device-dispatch");

    let mut running = Running::spawn(both_channels(&binary));
    let mut link = Link::connect(&running.select("lines").address, Wire::Lines);
    // `get_item` não foi sobrescrito: cai no método do primeiro pedido, `get_config`.
    for (name, method) in [
        ("get_version", "get_version"),
        ("get_config", "get_config"),
        ("get_item", "get_config"),
    ] {
        link.send(format!("{{\"id\":1,\"method\":\"{name}\",\"params\":[]}}\n").as_bytes());
        // As notificações gravadas do dispositivo (`from_device.key_method`) podem chegar antes da resposta.
        let reply = std::iter::from_fn(|| link.receive(Wire::Lines).ok())
            .find(|line| !line.starts_with(b"{\"method\""))
            .expect("a reply from the hook");
        assert_eq!(
            String::from_utf8_lossy(&reply),
            format!("{method} to_device.key_{name}\n")
        );
    }
}

#[test]
fn emit_with_build_leaves_an_executable_in_bin_with_the_fidelity_of_simulate() {
    let dir = workdir("build-flag");
    let capture = repo_root().join("corpus/jsonline/capture.pcap");
    let spec = dir.join("spec.json");
    camazotz(&["infer", capture.to_str().unwrap(), "-o", spec.to_str().unwrap()]);
    let crate_dir = dir.join("crate");
    let target = Path::new(env!("CARGO_TARGET_TMPDIR")).join("emit-simulator-target");
    let root = repo_root();
    let turn = one_build_at_a_time();
    let output = Command::new(env!("CARGO_BIN_EXE_camazotz"))
        .args(["emit", "simulator", "--spec"])
        .arg(&spec)
        .arg("--recording")
        .arg(&capture)
        .arg("-o")
        .arg(&crate_dir)
        .args(["--name", "device-built", "--camazotz-path"])
        .arg(&root)
        .arg("--build")
        .env("CARGO_TARGET_DIR", &target)
        .env("CARGO_NET_OFFLINE", "true")
        .output()
        .expect("run camazotz emit simulator --build");
    drop(turn);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let binary = crate_dir.join("bin/device-built");
    assert!(binary.is_file(), "no executable in {}", binary.display());
    // O alvo do ambiente foi respeitado: o crate não criou um `target/` próprio.
    assert!(!crate_dir.join("target").exists());
    assert!(target.join("debug/device-built").is_file());

    assert!(help(Command::new(&binary)).contains("Options:"));
    let recording = std::fs::read_to_string(crate_dir.join("recording.jsonl")).expect("the built-in recording");
    let expected = converse(&recording, &simulate(&spec, &capture), Wire::Lines);
    let mut command = Command::new(&binary);
    command.args(RUN_FLAGS);
    let generated = converse(&recording, &Running::start(command), Wire::Lines);
    assert_eq!(generated.replies, expected.replies);
    let levels = levels(&spec, &recording, &generated);
    log_levels("build jsonline", &levels);
}
