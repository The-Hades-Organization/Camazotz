//! Ponta a ponta sobre o corpus sintético `tlvshared`: quatro tipos de pedido dividem a tag externa e todas as
//! respostas dividem também a de segundo nível. Só o id ecoado dentro do TLV liga cada resposta ao seu pedido.

use std::collections::BTreeMap;
use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde_json::Value;

const PROTOCOL: &str = "tlvshared";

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
        .join("tlvshared-e2e")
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
        .arg(corpus_dir().join("scripts/generate_tlvshared.py"))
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
fn given_a_shared_response_when_inferring_then_one_response_type_answers_the_four_request_types() {
    let (_, spec) = inferred_spec("links");
    let messages = spec["messages"].as_array().expect("messages");
    let of_role = |role: &str| -> Vec<&Value> { messages.iter().filter(|m| m["role"] == role).collect() };
    let (requests, responses) = (of_role("request"), of_role("response"));
    assert_eq!(requests.len(), 4, "{messages:?}");
    assert_eq!(responses.len(), 1, "{messages:?}");
    assert!(responses[0]["opcode"].is_null(), "{}", responses[0]);
    let mut linked = vec![&responses[0]["responds_to"]];
    linked.extend(responses[0]["responds_to_also"].as_array().expect("responds_to_also"));
    let mut linked: Vec<&str> = linked.iter().map(|id| id.as_str().expect("id")).collect();
    linked.sort_unstable();
    let mut ids: Vec<&str> = requests.iter().map(|m| m["id"].as_str().expect("id")).collect();
    ids.sort_unstable();
    assert_eq!(linked, ids);
}

#[test]
fn given_a_shared_response_when_inferring_then_every_type_has_a_second_level_key() {
    let (_, spec) = inferred_spec("keys");
    let mut paths: Vec<&str> = spec["tlv_keys"]
        .as_array()
        .expect("tlv_keys")
        .iter()
        .map(|key| key["path"].as_str().expect("path"))
        .collect();
    paths.sort_unstable();
    assert_eq!(paths, ["/30/a0", "/30/a1", "/30/a2", "/30/a3", "/30/a5"]);
}

#[test]
fn given_the_corpus_when_measuring_fidelity_then_n1_and_request_keyed_reach_90_percent() {
    let (spec, _) = inferred_spec("fidelity");
    let output = camazotz(&["fidelity", "--spec", text(&spec), text(&capture()), "--json"]);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let json: Value = serde_json::from_slice(&output.stdout).expect("the report is JSON");
    for (name, value) in [
        ("request_keyed", &json["request_keyed"]["total"]),
        ("N1", &json["total"]["n1"]),
    ] {
        let passed = value["passed"].as_u64().expect("passed");
        let applicable = value["applicable"].as_u64().expect("applicable");
        assert!(applicable >= 100, "{name}: {applicable}");
        assert!(passed * 100 >= applicable * 90, "{name} is {passed}/{applicable}");
    }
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

/// Os pares (pedido, resposta) do gabarito, com o id trocado por um que a gravação não tem.
fn pairs_with_new_ids() -> Vec<(Vec<u8>, Vec<u8>)> {
    let truth: Value =
        serde_json::from_slice(&std::fs::read(corpus_dir().join(PROTOCOL).join("truth.json")).expect("read truth"))
            .expect("truth is JSON");
    let mut requests = Vec::new();
    let mut responses = BTreeMap::new();
    for message in truth["messages"].as_array().expect("messages") {
        let id = unhex(message["request_id"].as_str().expect("request_id"));
        let bytes = unhex(message["fields"][0]["value"].as_str().expect("bytes"));
        let key = (message["stream"].as_u64().expect("stream"), id);
        if message["type"].as_str().expect("type").starts_with("request") {
            requests.push((key, bytes));
        } else {
            responses.insert(key, bytes);
        }
    }
    let renamed = |bytes: &[u8], old: &[u8], new: &[u8]| {
        let mut out = bytes.to_vec();
        let at = out.windows(old.len()).position(|window| window == old).expect("the id");
        out[at..at + new.len()].copy_from_slice(new);
        out
    };
    requests
        .iter()
        .enumerate()
        .map(|(n, (key, request))| {
            let response = responses.get(key).expect("every request has a response");
            let new = (0x7a00_0000 + u32::try_from(n).expect("few requests")).to_be_bytes();
            (renamed(request, &key.1, &new), renamed(response, &key.1, &new))
        })
        .collect()
}

#[test]
fn given_requests_with_new_ids_when_simulating_then_90_percent_get_the_response_of_their_pair() {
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
        .stderr(Stdio::null())
        .spawn()
        .expect("start the simulator");
    let _simulator = Simulator(child);

    let client = UdpSocket::bind("127.0.0.1:0").expect("client socket");
    client.connect(("127.0.0.1", port)).expect("connect");
    client
        .set_read_timeout(Some(Duration::from_millis(250)))
        .expect("read timeout");
    let pairs = pairs_with_new_ids();
    assert!(pairs.len() >= 100, "{}", pairs.len());
    let mut buffer = [0u8; 4096];
    let mut correct = 0;
    for (n, (request, expected)) in pairs.iter().enumerate() {
        // O processo ainda abre o socket: só o primeiro pedido se repete até haver resposta.
        let attempts = if n == 0 { 50 } else { 1 };
        let answer = (0..attempts).find_map(|_| {
            client.send(request).ok(); // porta ainda fechada: o ICMP volta como erro no próximo recv
            let answer = client.recv(&mut buffer).ok().map(|length| buffer[..length].to_vec());
            if answer.is_none() && n == 0 {
                std::thread::sleep(Duration::from_millis(100));
            }
            answer
        });
        correct += usize::from(answer.as_ref() == Some(expected));
    }
    assert!(correct * 100 >= pairs.len() * 90, "{correct}/{}", pairs.len());
}
