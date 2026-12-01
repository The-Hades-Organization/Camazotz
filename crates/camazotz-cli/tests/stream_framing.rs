//! Ponta a ponta sobre os corpora sintéticos `statusbyte` (byte de status, dados de 7 bits e blocos delimitados) e
//! `headermix` (blocos de cabeçalhos com pedidos sem corpo e quadros binários intercalados): o gerador é determinístico,
//! a inferência declara o enquadramento e o simulador no ar responde cada pedido.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::Duration;

use serde_json::Value;

const CORPUS: &str = "../../corpus";
const ANNOUNCE_PREFIX: &str = "simulator listening on ";
const ANNOUNCE_TIMEOUT: Duration = Duration::from_secs(20);
const READ_TIMEOUT: Duration = Duration::from_secs(10);

fn corpus_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(CORPUS)
}

fn capture(protocol: &str) -> PathBuf {
    corpus_dir().join(protocol).join("capture.pcap")
}

fn workdir(name: &str) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let unique = format!("{}-{}-{name}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("stream-framing-e2e")
        .join(unique);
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

fn generator(protocol: &str, args: &[&str]) -> Output {
    Command::new("python3")
        .arg(corpus_dir().join(format!("scripts/generate_{protocol}.py")))
        .args(args)
        .output()
        .expect("run python3 on the corpus generator")
}

fn infer(protocol: &str) -> PathBuf {
    let spec = workdir(protocol).join("spec.json");
    let output = camazotz(&["infer", text(&capture(protocol)), "-o", text(&spec)]);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    spec
}

fn spec_json(path: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(path).expect("read the spec")).expect("spec JSON")
}

fn fidelity(spec: &Path, protocol: &str) -> Value {
    let capture = capture(protocol);
    let output = camazotz(&["fidelity", "--spec", text(spec), text(&capture), "--json"]);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    serde_json::from_slice(&output.stdout).expect("the report is JSON")
}

fn assert_generator_matches_the_corpus(protocol: &str) {
    let check = generator(protocol, &["--check"]);
    assert!(
        check.status.success(),
        "{}{}",
        String::from_utf8_lossy(&check.stdout),
        String::from_utf8_lossy(&check.stderr)
    );
    let out = workdir("generated");
    let output = generator(protocol, &["--out", text(&out)]);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    for name in ["capture.pcap", "truth.json"] {
        let generated = std::fs::read(out.join(protocol).join(name)).expect("read the generated file");
        let committed = std::fs::read(corpus_dir().join(protocol).join(name)).expect("read the committed file");
        assert!(generated == committed, "{protocol}: {name} differs from the corpus");
    }
}

/// Simulador em segundo plano, já conectado; o processo é encerrado quando o dono sai de escopo.
struct Simulator {
    child: Child,
    client: TcpStream,
    received: Vec<u8>,
}

impl Simulator {
    fn start(spec: &Path, protocol: &str) -> Self {
        let log = workdir("simulate").join("session.jsonl");
        let capture = capture(protocol);
        let mut child = Command::new(env!("CARGO_BIN_EXE_camazotz"))
            .args(["simulate", "--spec", text(spec), "--recording", text(&capture)])
            .args(["--listen", "127.0.0.1:0", "--timing", "none", "--log", text(&log)])
            .stderr(Stdio::piped())
            .spawn()
            .expect("start the simulator");
        let stderr = child.stderr.take().expect("the simulator stderr is piped");
        let (sender, receiver) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                if let Some(rest) = line.strip_prefix(ANNOUNCE_PREFIX) {
                    let address = rest.split_whitespace().next().unwrap_or_default().to_string();
                    if sender.send(address).is_err() {
                        break;
                    }
                }
            }
        });
        let connected = receiver
            .recv_timeout(ANNOUNCE_TIMEOUT)
            .map_err(|err| err.to_string())
            .and_then(|address| TcpStream::connect(address).map_err(|err| err.to_string()));
        match connected {
            Ok(client) => {
                client
                    .set_read_timeout(Some(READ_TIMEOUT))
                    .expect("set the read timeout");
                Self {
                    child,
                    client,
                    received: Vec::new(),
                }
            }
            Err(err) => {
                child.kill().expect("stop the unreachable simulator");
                child.wait().expect("reap the simulator");
                panic!("the simulator is not reachable: {err}");
            }
        }
    }

    fn send(&mut self, bytes: &[u8]) {
        self.client.write_all(bytes).expect("send to the simulator");
    }

    /// Lê até `done` aceitar o que chegou.
    fn read_until(&mut self, done: impl Fn(&[u8]) -> bool) -> &[u8] {
        let mut chunk = [0; 4096];
        while !done(&self.received) {
            let read = self.client.read(&mut chunk).expect("the simulator answers in time");
            assert!(read > 0, "the simulator closed after {:02x?}", self.received);
            self.received.extend_from_slice(&chunk[..read]);
        }
        &self.received
    }
}

impl Drop for Simulator {
    fn drop(&mut self) {
        self.child.kill().expect("stop the simulator");
        self.child.wait().expect("reap the simulator");
    }
}

#[test]
fn given_the_status_byte_corpus_when_regenerating_then_it_matches_the_committed_files() {
    assert_generator_matches_the_corpus("statusbyte");
}

#[test]
fn given_the_interleaved_corpus_when_regenerating_then_it_matches_the_committed_files() {
    assert_generator_matches_the_corpus("headermix");
}

#[test]
fn given_status_bytes_and_blocks_when_inferring_then_both_directions_declare_them() {
    let spec = spec_json(&infer("statusbyte"));
    for direction in ["to_device", "from_device"] {
        let framing = &spec["framing"][direction];
        assert_eq!(framing["kind"], "status_byte", "{direction}: {framing}");
        assert_eq!(framing["block"]["start"], 0xF0, "{direction}: {framing}");
        assert_eq!(framing["block"]["end"], 0xF7, "{direction}: {framing}");
    }
}

#[test]
fn given_bodiless_requests_and_binary_frames_when_inferring_then_each_direction_has_its_framing() {
    let spec = spec_json(&infer("headermix"));
    let to_device = &spec["framing"]["to_device"];
    assert_eq!(to_device["kind"], "header_block", "{to_device}");
    assert!(to_device["length_header"].is_null(), "{to_device}");
    let from_device = &spec["framing"]["from_device"];
    assert_eq!(from_device["kind"], "interleaved_header_block", "{from_device}");
    assert_eq!(from_device["length_header"], "Body-Length", "{from_device}");
    assert_eq!(from_device["marker"], u64::from(b'$'), "{from_device}");
}

#[test]
fn given_the_status_byte_corpus_when_measuring_fidelity_then_requests_and_responses_pair() {
    let report = fidelity(&infer("statusbyte"), "statusbyte");
    assert!(
        report["exchanges"].as_u64().is_some_and(|count| count >= 60),
        "{report}"
    );
    let n2 = &report["total"]["n2"];
    assert_eq!(n2["applicable"], n2["passed"], "{n2}");
}

#[test]
fn given_the_interleaved_corpus_when_measuring_fidelity_then_every_exchange_is_answered() {
    let report = fidelity(&infer("headermix"), "headermix");
    assert!(
        report["exchanges"].as_u64().is_some_and(|count| count >= 50),
        "{report}"
    );
    let n1 = &report["total"]["n1"];
    assert_eq!(n1["applicable"], n1["passed"], "{n1}");
}

#[test]
fn given_three_requests_in_one_segment_when_simulating_status_bytes_then_each_gets_its_response() {
    let mut simulator = Simulator::start(&infer("statusbyte"), "statusbyte");
    // select (1 byte de dado), set (2 bytes) e um bloco de leitura, colados.
    simulator.send(&[0xC0, 0x05, 0x90, 0x01, 0x02, 0xF0, 0x7D, 0x01, 0x03, 0xF7]);
    let statuses = |bytes: &[u8]| -> Vec<u8> {
        bytes
            .iter()
            .filter(|byte| **byte >= 0x80 && **byte != 0xF7)
            .map(|byte| byte & 0xF0)
            .collect()
    };
    let received = simulator.read_until(|bytes| statuses(bytes).len() >= 3 && bytes.ends_with(&[0xF7]));
    assert_eq!(statuses(received), [0xD0, 0xA0, 0xF0], "{received:02x?}");
}

#[test]
fn given_bodiless_requests_when_simulating_the_interleaved_protocol_then_each_gets_its_response() {
    let mut simulator = Simulator::start(&infer("headermix"), "headermix");
    let status_line = b"MXT/1.0 200 OK\r\n";
    for (sent, method) in ["HELLO", "PING"].into_iter().enumerate() {
        simulator.send(format!("{method} / MXT/1.0\r\nSeq: 71\r\nClient: console-1\r\n\r\n").as_bytes());
        simulator.read_until(|bytes| {
            let heads = bytes
                .windows(status_line.len())
                .filter(|window| window == status_line)
                .count();
            heads > sent && bytes.ends_with(b"\r\n\r\n")
        });
    }
}

#[test]
fn given_a_block_that_ends_with_its_own_start_when_reading_the_spec_then_it_is_refused() {
    let mut spec = spec_json(&infer("statusbyte"));
    spec["framing"]["to_device"]["block"]["end"] = spec["framing"]["to_device"]["block"]["start"].clone();
    let edited = workdir("invalid").join("spec.json");
    std::fs::write(&edited, serde_json::to_vec(&spec).expect("serialize")).expect("write the edited spec");
    let output = camazotz(&["fidelity", "--spec", text(&edited), text(&capture("statusbyte"))]);
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("two distinct status bytes"));
}
