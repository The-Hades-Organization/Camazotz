//! Ponta a ponta sobre o corpus sintético `tlvshortid`: quase todos os pedidos também fecham com o comprimento lido
//! como um byte fixo; só a forma curta ou longa fecha todos.

use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde_json::Value;

const PROTOCOL: &str = "tlvshortid";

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
        .join("tlvshortid-e2e")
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

#[test]
fn given_the_committed_corpus_when_checking_then_it_matches_its_ground_truth() {
    let output = Command::new("python3")
        .arg(corpus_dir().join("scripts/generate_tlvshortid.py"))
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
fn given_requests_that_also_close_with_a_fixed_length_when_inferring_then_short_or_long_wins() {
    let (_, spec) = inferred_spec("encoding");
    let structures = spec["structures"].as_array().expect("structures");
    assert!(!structures.is_empty());
    for structure in structures {
        assert_eq!(structure["tag"]["form"], "fixed", "{}", structure["message"]);
        assert_eq!(structure["length"]["form"], "short_long", "{}", structure["message"]);
    }
    let paths: Vec<&str> = spec["tlv_keys"]
        .as_array()
        .expect("tlv_keys")
        .iter()
        .map(|key| key["path"].as_str().expect("path"))
        .collect();
    assert!(paths.contains(&"/30/a0") && paths.contains(&"/30/a1"), "{paths:?}");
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

/// A mensagem com outro id, os comprimentos de fora recalculados.
fn with_id(message: &[u8], id: &[u8]) -> Vec<u8> {
    let (outer, content, _) = split_block(message);
    let (operation, inside, _) = split_block(content);
    let (id_tag, _, rest) = split_block(inside);
    let renamed = [block(id_tag, id), rest.to_vec()].concat();
    block(outer, &block(operation, &renamed))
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

fn assert_new_ids_are_echoed(width: usize) {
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
    let mut correct = 0;
    for (n, (request, response)) in pairs.iter().enumerate() {
        // Ids de 3 ou 4 bytes que a gravação não tem: o primeiro byte fica abaixo de 0x80.
        let id = u32::try_from(n).expect("few requests") | 0x7a << (8 * (width - 1));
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
        correct += usize::from(answer.as_ref() == Some(&expected));
    }
    assert!(correct * 100 >= pairs.len() * 99, "{correct}/{}", pairs.len());
}

#[test]
fn given_requests_with_new_3_byte_ids_when_simulating_then_the_response_echoes_them() {
    assert_new_ids_are_echoed(3);
}

#[test]
fn given_requests_with_new_4_byte_ids_when_simulating_then_the_response_echoes_them() {
    assert_new_ids_are_echoed(4);
}
