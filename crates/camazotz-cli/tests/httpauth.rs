//! Ponta a ponta sobre o corpus sintético `httpauth` (serviço HTTP genérico em que o corpo prova a senha com um resumo
//! de nonce, data e senha): com a senha dada, o simulador confere a prova de pedidos com nonces nunca gravados.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use sha2::{Digest, Sha256};

const CORPUS: &str = "../../corpus";
const PROTOCOL: &str = "httpauth";
const PASSWORD: &str = "corpus-passphrase";

fn corpus_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(CORPUS)
}

fn capture() -> PathBuf {
    corpus_dir().join(PROTOCOL).join("capture.pcap")
}

/// Diretório próprio de cada chamada: o `CARGO_TARGET_TMPDIR` pode ser compartilhado com outras execuções.
fn workdir(name: &str) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let unique = format!("{}-{}-{name}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("httpauth-e2e").join(unique);
    std::fs::create_dir_all(&dir).expect("create the test work directory");
    dir
}

fn text(path: &Path) -> &str {
    path.to_str().expect("test paths are UTF-8")
}

fn generator(args: &[&str]) -> Output {
    Command::new("python3")
        .arg(corpus_dir().join("scripts/generate_httpauth.py"))
        .args(args)
        .output()
        .expect("run python3 on the corpus generator")
}

fn infer(dir: &Path) -> PathBuf {
    let spec = dir.join("spec.json");
    let output = Command::new(env!("CARGO_BIN_EXE_camazotz"))
        .args(["infer", text(&capture()), "-o", text(&spec)])
        .output()
        .expect("run the camazotz binary");
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    spec
}

fn simulate(password: &str) -> Command {
    let dir = workdir("simulate");
    let spec = infer(&dir);
    let file = dir.join("password");
    std::fs::write(&file, format!("{password}\n")).expect("write the password file");
    let mut command = Command::new(env!("CARGO_BIN_EXE_camazotz"));
    command
        .args(["simulate", "--spec", text(&spec), "--recording", text(&capture())])
        .args([
            "--listen",
            "127.0.0.1:0",
            "--timing",
            "none",
            "--allow-captured-identity",
        ])
        .args(["--password-file", text(&file), "--log", text(&dir.join("session.log"))])
        .stderr(Stdio::piped());
    command
}

/// Encerra o simulador mesmo quando o teste falha.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        self.0.kill().ok();
        self.0.wait().ok();
    }
}

fn start() -> (Running, SocketAddr) {
    let mut child = Running(simulate(PASSWORD).spawn().expect("start the simulator"));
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

fn base64(bytes: &[u8]) -> String {
    const DIGITS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::new();
    for chunk in bytes.chunks(3) {
        let mut block = [0_u8; 3];
        block[..chunk.len()].copy_from_slice(chunk);
        let word = u32::from_be_bytes([0, block[0], block[1], block[2]]);
        for index in 0..4 {
            let digit = DIGITS[(word >> (18 - 6 * index)) as usize & 63];
            text.push(if index <= chunk.len() { char::from(digit) } else { '=' });
        }
    }
    text
}

fn request(operation: &str, nonce: u8, password: &str) -> String {
    let nonce = [nonce; 16];
    let issued = "2031-05-06T07:08:09Z";
    let proof = base64(&Sha256::digest(
        [&nonce[..], issued.as_bytes(), password.as_bytes()].concat(),
    ));
    let body = format!(
        "<Request><Auth><User>operator</User><Proof>{proof}</Proof><Nonce>{}</Nonce><Issued>{issued}</Issued></Auth>\
         <{operation}/></Request>",
        base64(&nonce)
    );
    format!(
        "POST /service HTTP/1.1\r\nHost: device-1\r\nContent-Type: application/xml\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

fn ask(address: SocketAddr, request: &str) -> String {
    let mut stream = TcpStream::connect(address).expect("connect to the simulator");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("set the read timeout");
    stream.write_all(request.as_bytes()).expect("send the request");
    let mut reader = BufReader::new(stream);
    let mut head = String::new();
    let mut length = 0;
    loop {
        let mut line = String::new();
        assert!(
            reader.read_line(&mut line).expect("read the head") > 0,
            "connection closed: {head}"
        );
        if let Some(value) = line.strip_prefix("Content-Length: ") {
            length = value.trim().parse().expect("a numeric length");
        }
        head.push_str(&line);
        if line == "\r\n" {
            break;
        }
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body).expect("read the body");
    head + std::str::from_utf8(&body).expect("a text body")
}

#[test]
fn given_the_generator_when_run_again_then_the_corpus_is_the_committed_one() {
    let check = generator(&["--check"]);
    assert!(check.status.success(), "{}", String::from_utf8_lossy(&check.stdout));
    let out = workdir("generate");
    assert!(generator(&["--out", text(&out)]).status.success());
    for name in ["capture.pcap", "truth.json"] {
        let generated = std::fs::read(out.join(PROTOCOL).join(name)).expect("read the generated file");
        let committed = std::fs::read(corpus_dir().join(PROTOCOL).join(name)).expect("read the committed file");
        assert!(generated == committed, "{name} differs from the corpus");
    }
}

#[test]
fn given_the_password_when_a_new_nonce_proves_it_then_the_operation_answers_and_a_wrong_one_is_refused() {
    let (_simulator, address) = start();
    for (nonce, operation) in [(1, "GetInfo"), (2, "GetStatus"), (3, "GetChannels"), (4, "GetLimits")] {
        let right = ask(address, &request(operation, nonce, PASSWORD));
        assert!(right.starts_with("HTTP/1.1 200 OK"), "{operation}: {right}");
        assert!(
            right.contains(&format!("<{operation}Response>")),
            "{operation}: {right}"
        );
        let wrong = ask(address, &request(operation, nonce + 100, "another"));
        assert!(wrong.starts_with("HTTP/1.1 401 Unauthorized"), "{operation}: {wrong}");
        assert!(wrong.contains("Authentication failed"), "{operation}: {wrong}");
    }
}

#[test]
fn given_a_password_no_recorded_request_proves_when_starting_then_the_simulator_refuses_to_run() {
    let output = simulate("another").output().expect("run the simulator");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("no recorded request carries a proof"), "{stderr}");
}
