//! Ponta a ponta sobre o corpus sintético `tlvwrite`: leitura simples, leitura em bloco e escrita sob o mesmo envelope,
//! com id aleatório de 1 a 4 bytes e todas as respostas no mesmo bloco de operação. Duas gravações de seeds diferentes.

use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde_json::Value;

const PROTOCOL: &str = "tlvwrite";
const RECORDINGS: [(&str, &str); 2] = [("capture.pcap", "truth.json"), ("capture-b.pcap", "truth-b.json")];
/// Tag do bloco de operação de cada tipo de pedido do corpus.
const GET: u8 = 0xa0;
const SET: u8 = 0xa3;
const BULK: u8 = 0xa5;

fn corpus_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus")
}

/// Diretório próprio de cada chamada, para um teste não ler o `spec.json` que outro está escrevendo.
fn workdir(name: &str) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let unique = format!("{}-{}-{name}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("tlvwrite-e2e").join(unique);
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

fn inferred_spec(capture: &str) -> (PathBuf, Value) {
    let spec = workdir(capture).join("spec.json");
    let recording = corpus_dir().join(PROTOCOL).join(capture);
    let output = camazotz(&["infer", text(&recording), "-o", text(&spec)]);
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

/// Os blocos em sequência de `bytes`: (tag, valor).
fn blocks(mut bytes: &[u8]) -> Vec<(u8, &[u8])> {
    let mut found = Vec::new();
    while !bytes.is_empty() {
        let (tag, value, after) = split_block(bytes);
        found.push((tag, value));
        bytes = after;
    }
    found
}

fn join(parts: &[(u8, Vec<u8>)]) -> Vec<u8> {
    parts.iter().flat_map(|(tag, value)| block(*tag, value)).collect()
}

fn owned(bytes: &[u8]) -> Vec<(u8, Vec<u8>)> {
    blocks(bytes)
        .into_iter()
        .map(|(tag, value)| (tag, value.to_vec()))
        .collect()
}

/// A tag do bloco de operação, o terceiro da mensagem.
fn operation_of(message: &[u8]) -> u8 {
    blocks(split_block(message).1)[2].0
}

/// A mensagem com outro id (a primeira folha da operação) e, quando há, outro valor em cada variável da lista (o último
/// bloco da operação), com os comprimentos recalculados.
fn rewritten(message: &[u8], id: &[u8], values: Option<&[(u8, Vec<u8>)]>) -> Vec<u8> {
    let (outer, content, _) = split_block(message);
    let mut envelope = owned(content);
    let mut operation = owned(&envelope[2].1);
    operation[0].1 = id.to_vec();
    if let Some(values) = values {
        let list = operation.last_mut().expect("variable list");
        let mut variables = owned(&list.1);
        for (variable, value) in variables.iter_mut().zip(values) {
            let name = owned(&variable.1).remove(0);
            variable.1 = join(&[name, value.clone()]);
        }
        list.1 = join(&variables);
    }
    envelope[2].1 = join(&operation);
    block(outer, &join(&envelope))
}

/// Valores que a gravação não tem: inteiro e texto alternados, de larguras que mudam com `n`.
fn new_values(n: usize) -> Vec<(u8, Vec<u8>)> {
    let letter = b'A' + u8::try_from(n % 26).expect("a letter");
    (0..3)
        .map(|at| match (n + at) % 2 {
            0 => (0x02, vec![0x5a; n % 3 + 1]),
            _ => (0x04, vec![letter; [2, 30, 150][n % 3]]),
        })
        .collect()
}

/// Os pares (pedido, resposta) do gabarito: no corpus a resposta segue o pedido.
fn recorded_pairs(truth: &str) -> Vec<(Vec<u8>, Vec<u8>)> {
    let truth: Value =
        serde_json::from_slice(&std::fs::read(corpus_dir().join(PROTOCOL).join(truth)).expect("read truth"))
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
        .arg(corpus_dir().join("scripts/generate_tlvwrite.py"))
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
fn given_a_rare_write_request_when_inferring_then_a_response_answers_it_and_echoes_its_id() {
    for (capture, _) in RECORDINGS {
        let (_, spec) = inferred_spec(capture);
        let keys = spec["tlv_keys"].as_array().expect("tlv keys");
        for path in ["/30/a3", "/30/a5"] {
            let key = keys.iter().find(|key| key["path"] == path);
            let request = &key.unwrap_or_else(|| panic!("{capture}: no key {path}"))["message"];
            // A resposta compartilhada por vários pedidos escreve o passo da operação como `*`.
            let echo_paths = [format!("{path}/02"), "/30/*/02".to_owned()];
            let echoes = spec["messages"].as_array().expect("messages").iter().any(|message| {
                let also = message["responds_to_also"].as_array();
                let answers = message["responds_to"] == *request || also.is_some_and(|also| also.contains(request));
                answers
                    && spec["structures"]
                        .as_array()
                        .expect("structures")
                        .iter()
                        .any(|structure| {
                            structure["message"] == message["id"]
                                && structure["nodes"].as_array().expect("nodes").iter().any(|node| {
                                    node["path"] == "/30/a2/02"
                                        && echo_paths.iter().any(|echo| node["request_path"] == *echo)
                                })
                        })
            });
            assert!(echoes, "{capture}: no response echoes the id of {request}");
        }
    }
}

/// Manda cada pedido gravado com um id novo (e, na escrita, valores novos) e confere a resposta byte a byte.
fn wrong_answers(capture: &str, truth: &str) -> Vec<(usize, u8)> {
    let (spec, _) = inferred_spec(capture);
    let recording = corpus_dir().join(PROTOCOL).join(capture);
    let port = {
        let probe = UdpSocket::bind("127.0.0.1:0").expect("a free port");
        probe.local_addr().expect("local address").port()
    };
    let child = Command::new(env!("CARGO_BIN_EXE_camazotz"))
        .args(["simulate", "--spec", text(&spec), "--recording", text(&recording)])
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
    let pairs = recorded_pairs(truth);
    for operation in [GET, SET, BULK] {
        assert!(pairs.iter().any(|(request, _)| operation_of(request) == operation));
    }
    let mut buffer = [0u8; 8192];
    let mut wrong = Vec::new();
    for (n, (request, response)) in pairs.iter().enumerate() {
        // Larguras de 1 a 4 bytes; o primeiro byte fica abaixo de 0x80.
        let width = n % 4 + 1;
        let id = (u32::try_from(n).expect("few requests") % 0x80) | (0x7a << (8 * (width - 1)));
        let id = &id.to_be_bytes()[4 - width..];
        let operation = operation_of(request);
        let values = (operation == SET).then(|| new_values(n));
        let request = rewritten(request, id, values.as_deref());
        let expected = rewritten(response, id, values.as_deref());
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
            wrong.push((n, operation));
        }
    }
    wrong
}

#[test]
fn given_new_ids_and_written_values_when_simulating_the_first_recording_then_every_request_is_answered() {
    let (capture, truth) = RECORDINGS[0];
    let wrong = wrong_answers(capture, truth);
    assert!(wrong.is_empty(), "{} wrong: {wrong:?}", wrong.len());
}

#[test]
fn given_new_ids_and_written_values_when_simulating_the_second_recording_then_every_request_is_answered() {
    let (capture, truth) = RECORDINGS[1];
    let wrong = wrong_answers(capture, truth);
    assert!(wrong.is_empty(), "{} wrong: {wrong:?}", wrong.len());
}
