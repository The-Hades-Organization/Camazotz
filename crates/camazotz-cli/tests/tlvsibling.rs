//! Ponta a ponta sobre o corpus sintético `tlvsibling`: o id de correlação é a primeira de três folhas irmãs de mesma
//! tag, tem de 1 a 4 bytes, e há tipos de resposta cujos comprimentos usam todos a forma longa.

use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde_json::Value;

const PROTOCOL: &str = "tlvsibling";

fn corpus_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus")
}

fn capture() -> PathBuf {
    corpus_dir().join(PROTOCOL).join("capture.pcap")
}

/// Diretório próprio de cada chamada, para um teste não ler o `spec.json` que outro está escrevendo.
fn workdir(name: &str) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let unique = format!("{}-{}-{name}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("tlvsibling-e2e")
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

fn inferred_spec(name: &str) -> (PathBuf, Value) {
    let spec = workdir(name).join("spec.json");
    let output = camazotz(&["infer", text(&capture()), "-o", text(&spec)]);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let value = serde_json::from_slice(&std::fs::read(&spec).expect("read the spec")).expect("spec is JSON");
    (spec, value)
}

/// Encerra o simulador mesmo que o teste falhe.
struct Simulator(Child);

impl Drop for Simulator {
    fn drop(&mut self) {
        self.0.kill().ok(); // o processo pode já ter saído
        self.0.wait().ok();
    }
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex"))
        .collect()
}

/// O bloco no começo de `bytes` e o que sobra depois dele (comprimentos curtos ou longos, como no corpus).
fn split_block(bytes: &[u8]) -> (u8, &[u8], &[u8]) {
    let (start, size) = match bytes[1] {
        short @ 0..=0x7f => (2, usize::from(short)),
        0x81 => (3, usize::from(bytes[2])),
        _ => (4, usize::from(bytes[2]) << 8 | usize::from(bytes[3])),
    };
    (bytes[0], &bytes[start..start + size], &bytes[start + size..])
}

fn block(tag: u8, value: &[u8]) -> Vec<u8> {
    let size = u16::try_from(value.len()).expect("short messages").to_be_bytes();
    let mut out = vec![tag];
    match value.len() {
        0..=0x7f => out.push(size[1]),
        0x80..=0xff => out.extend([0x81, size[1]]),
        _ => out.extend([0x82, size[0], size[1]]),
    }
    out.extend_from_slice(value);
    out
}

/// A mensagem do corpus `tlvsibling` com outro id (a primeira folha da operação), os comprimentos recalculados.
fn with_id(message: &[u8], id: &[u8]) -> Vec<u8> {
    let (outer, content, _) = split_block(message);
    let (_, _, after_version) = split_block(content);
    let (_, _, operation_block) = split_block(after_version);
    let (operation, inside, _) = split_block(operation_block);
    let (id_tag, _, codes) = split_block(inside);
    let renamed = [block(id_tag, id), codes.to_vec()].concat();
    let envelope = &content[..content.len() - operation_block.len()];
    block(outer, &[envelope.to_vec(), block(operation, &renamed)].concat())
}

fn recorded_id_width(message: &[u8]) -> usize {
    let (_, content, _) = split_block(message);
    let (_, _, after_version) = split_block(content);
    let (_, _, operation_block) = split_block(after_version);
    let (_, inside, _) = split_block(operation_block);
    split_block(inside).1.len()
}

/// Os pares (pedido, resposta) do gabarito: no corpus a resposta segue o pedido.
fn recorded_pairs() -> Vec<(Vec<u8>, Vec<u8>)> {
    let truth: Value =
        serde_json::from_slice(&std::fs::read(corpus_dir().join(PROTOCOL).join("truth.json")).expect("read truth"))
            .expect("truth is JSON");
    let bytes: Vec<Vec<u8>> = truth["messages"]
        .as_array()
        .expect("messages")
        .iter()
        .map(|message| unhex(message["fields"][0]["value"].as_str().expect("bytes")))
        .collect();
    bytes.chunks(2).map(|pair| (pair[0].clone(), pair[1].clone())).collect()
}

#[test]
fn given_the_committed_corpus_when_checking_then_it_matches_its_ground_truth() {
    let output = Command::new("python3")
        .arg(corpus_dir().join("scripts/generate_tlvsibling.py"))
        .arg("--check")
        .output()
        .expect("run python3 on the corpus generator");
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn given_a_type_with_only_long_lengths_when_inferring_then_it_uses_the_encoding_of_the_other_types() {
    let (_, spec) = inferred_spec("encoding");
    let structures = spec["structures"].as_array().expect("structures");
    assert!(!structures.is_empty());
    for structure in structures {
        assert_eq!(structure["tag"]["form"], "fixed", "{}", structure["message"]);
        assert_eq!(structure["length"]["form"], "short_long", "{}", structure["message"]);
    }
}

#[test]
fn given_requests_with_a_new_id_of_another_width_when_simulating_then_every_response_echoes_it() {
    let (spec, _) = inferred_spec("simulate");
    let port = {
        let probe = UdpSocket::bind("127.0.0.1:0").expect("a free port");
        probe.local_addr().expect("local address").port()
    };
    let child = Command::new(env!("CARGO_BIN_EXE_camazotz"))
        .args(["simulate", "--spec", text(&spec), "--recording", text(&capture())])
        .args([
            "--role",
            "server",
            "--listen",
            &format!("127.0.0.1:{port}"),
            "--timing",
            "none",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("start the simulator");
    let _simulator = Simulator(child);

    let client = UdpSocket::bind("127.0.0.1:0").expect("client socket");
    client.connect(("127.0.0.1", port)).expect("connect");
    client
        .set_read_timeout(Some(Duration::from_millis(250)))
        .expect("read timeout");
    let pairs = recorded_pairs();
    assert!(pairs.len() >= 100, "{}", pairs.len());
    let mut buffer = [0u8; 4096];
    let mut wrong = Vec::new();
    for (n, (request, response)) in pairs.iter().enumerate() {
        // Largura sempre diferente da gravada; o primeiro byte fica abaixo de 0x80.
        let width = (recorded_id_width(request) + n % 3) % 4 + 1;
        let id = (u32::try_from(n).expect("few requests") % 0x80) | (0x7a << (8 * (width - 1)));
        let id = &id.to_be_bytes()[4 - width..];
        let (request, expected) = (with_id(request, id), with_id(response, id));
        // O processo ainda abre o socket: só o primeiro pedido se repete até haver resposta.
        let attempts = if n == 0 { 50 } else { 1 };
        let answer = (0..attempts).find_map(|_| {
            client.send(&request).ok(); // porta ainda fechada: o ICMP volta como erro no próximo recv
            let answer = client.recv(&mut buffer).ok().map(|length| buffer[..length].to_vec());
            if answer.is_none() && n == 0 {
                std::thread::sleep(Duration::from_millis(100));
            }
            answer
        });
        if answer.as_ref() != Some(&expected) {
            wrong.push(n);
        }
    }
    assert!(wrong.is_empty(), "{} of {} wrong: {wrong:?}", wrong.len(), pairs.len());
}
