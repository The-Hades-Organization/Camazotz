//! Ponta a ponta sobre o corpus sintético `playvariant` (controle de mídia no estilo RTSP em que o mesmo `PLAY`, com o
//! mesmo status, foi respondido com e sem o cabeçalho `Stream-Info`): o simulador serve sempre a variante completa.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

const CORPUS: &str = "../../corpus";
const PROTOCOL: &str = "playvariant";
const CAPTURES: [&str; 3] = ["capture.pcap", "capture-b.pcap", "capture-c.pcap"];
const URL: &str = "rtsp://192.0.2.53/media/1";

fn corpus_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(CORPUS)
}

/// Diretório próprio de cada chamada: o `CARGO_TARGET_TMPDIR` pode ser compartilhado com outras execuções.
fn workdir(name: &str) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let unique = format!("{}-{}-{name}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("playvariant-e2e")
        .join(unique);
    std::fs::create_dir_all(&dir).expect("create the test work directory");
    dir
}

fn text(path: &Path) -> &str {
    path.to_str().expect("test paths are UTF-8")
}

fn generator(args: &[&str]) -> Output {
    Command::new("python3")
        .arg(corpus_dir().join("scripts/generate_playvariant.py"))
        .args(args)
        .output()
        .expect("run python3 on the corpus generator")
}

/// Encerra o simulador mesmo quando o teste falha.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        self.0.kill().ok();
        self.0.wait().ok();
    }
}

fn start(capture: &str) -> (Running, SocketAddr) {
    let dir = workdir("simulate");
    let capture = corpus_dir().join(PROTOCOL).join(capture);
    let spec = dir.join("spec.json");
    let output = Command::new(env!("CARGO_BIN_EXE_camazotz"))
        .args(["infer", text(&capture), "-o", text(&spec)])
        .output()
        .expect("run the camazotz binary");
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let mut child = Running(
        Command::new(env!("CARGO_BIN_EXE_camazotz"))
            .args(["simulate", "--spec", text(&spec), "--recording", text(&capture)])
            .args(["--listen", "127.0.0.1:0", "--timing", "none"])
            .args(["--allow-captured-identity", "--log", text(&dir.join("session.log"))])
            .stderr(Stdio::piped())
            .spawn()
            .expect("start the simulator"),
    );
    let stderr = child.0.stderr.take().expect("piped stderr");
    let address = BufReader::new(stderr)
        .lines()
        .map(|line| line.expect("read stderr"))
        .find_map(|line| {
            let rest = line.strip_prefix("simulator listening on ")?;
            rest.split_whitespace().next()?.parse().ok()
        })
        .expect("the simulator announces its address");
    (child, address)
}

struct Client {
    stream: TcpStream,
    sequence: u32,
}

impl Client {
    fn connect(address: SocketAddr, first_sequence: u32) -> Self {
        let stream = TcpStream::connect(address).expect("connect to the simulator");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .expect("set the read timeout");
        Self {
            stream,
            sequence: first_sequence,
        }
    }

    /// Manda o pedido e devolve a resposta, conferindo o status.
    fn ask(&mut self, method: &str, headers: &str) -> String {
        let sequence = self.sequence;
        self.sequence += 1;
        let request = format!("{method} {URL} RTSP/1.0\r\nCSeq: {sequence}\r\nUser-Agent: viewer-1\r\n{headers}\r\n");
        self.stream.write_all(request.as_bytes()).expect("send the request");
        let mut response = Vec::new();
        let mut byte = [0_u8; 1];
        while !response.ends_with(b"\r\n\r\n") {
            self.stream.read_exact(&mut byte).expect("read the response");
            response.push(byte[0]);
        }
        let response = String::from_utf8(response).expect("the response is text");
        assert!(response.starts_with("RTSP/1.0 200 OK\r\n"), "{response}");
        response
    }
}

fn header<'a>(response: &'a str, name: &str) -> Option<&'a str> {
    response
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(": "))
}

#[test]
fn given_the_committed_corpus_when_checking_then_it_matches_its_ground_truth() {
    let output = generator(&["--check"]);
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn given_the_generator_when_run_then_the_captures_are_the_committed_ones() {
    let out = workdir("generate");
    let output = generator(&["--out", text(&out)]);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    for name in CAPTURES {
        let generated = std::fs::read(out.join(PROTOCOL).join(name)).expect("read the generated file");
        let committed = std::fs::read(corpus_dir().join(PROTOCOL).join(name)).expect("read the committed file");
        assert!(generated == committed, "{name} differs from the corpus");
    }
}

#[test]
fn given_play_answered_with_and_without_a_header_when_simulating_then_every_play_gets_the_fuller_reply() {
    for capture in CAPTURES {
        let (_running, address) = start(capture);
        // Sequências que a gravação não tem: nenhum PLAY é byte a byte um gravado, e só o desempate escolhe.
        for first_sequence in [400, 700, 900] {
            let mut client = Client::connect(address, first_sequence);
            client.ask("OPTIONS", "");
            let setup = client.ask("SETUP", "Transport: RTP/AVP/TCP;interleaved=0-1\r\n");
            let session = header(&setup, "Session").expect("SETUP names the session").to_owned();
            let named = format!("Session: {session}\r\n");
            for turn in 0..6 {
                let play = client.ask("PLAY", &format!("{named}Range: npt=0.000-\r\n"));
                let info = header(&play, "Stream-Info").unwrap_or_default();
                assert!(
                    info.contains(";seq=") && info.contains(";rtptime="),
                    "{capture}, CSeq from {first_sequence}, PLAY {turn}: {play}"
                );
                client.ask("PAUSE", &named);
            }
        }
    }
}

#[test]
fn given_a_play_identical_to_a_recorded_one_when_simulating_then_its_own_recorded_reply_still_wins() {
    let (_running, address) = start("capture.pcap");
    // O primeiro PLAY gravado (CSeq 103) foi respondido sem o cabeçalho: o conteúdo do pedido decide antes do desempate.
    let mut client = Client::connect(address, 101);
    client.ask("OPTIONS", "");
    let setup = client.ask("SETUP", "Transport: RTP/AVP/TCP;interleaved=0-1\r\n");
    let session = header(&setup, "Session").expect("SETUP names the session").to_owned();
    let play = client.ask("PLAY", &format!("Session: {session}\r\nRange: npt=0.000-\r\n"));
    assert_eq!(header(&play, "Stream-Info"), None, "{play}");
}
