//! Ponta a ponta sobre o corpus sintético `mgmtudp` (gerenciamento sobre UDP: um datagrama por mensagem, id de pedido
//! aleatório, opcode no primeiro byte): o gerador é determinístico, a inferência declara datagramas e o simulador
//! mede acima do piso.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

use camazotz_capture::{DeviceRole, Direction, Record, RecordingTransport, RecordingWriter};
use serde_json::Value;

const CORPUS: &str = "../../corpus";
const PROTOCOL: &str = "mgmtudp";

fn corpus_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(CORPUS)
}

fn capture() -> PathBuf {
    corpus_dir().join(PROTOCOL).join("capture.pcap")
}

/// Diretório próprio de cada chamada: o `CARGO_TARGET_TMPDIR` pode ser compartilhado entre execuções.
fn workdir(name: &str) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let unique = format!("{}-{}-{name}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("mgmtudp-e2e").join(unique);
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

fn generator(args: &[&str]) -> Output {
    Command::new("python3")
        .arg(corpus_dir().join("scripts/generate_mgmtudp.py"))
        .args(args)
        .output()
        .expect("run python3 on the corpus generator")
}

/// Infere a especificação da entrada e devolve o caminho do `spec.json` e o resumo (stdout e stderr).
fn infer(input: &Path) -> (PathBuf, String) {
    let spec = workdir("infer").join("spec.json");
    let output = camazotz(&["infer", text(input), "-o", text(&spec)]);
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(output.status.success(), "{stderr}");
    let summary = format!("{stdout}{stderr}");
    (spec, summary)
}

fn fidelity(spec: &Path, extra: &[&str]) -> (Output, Value) {
    let capture = capture();
    let mut args = vec!["fidelity", "--spec", text(spec), text(&capture), "--json"];
    args.extend_from_slice(extra);
    let output = camazotz(&args);
    let json = serde_json::from_slice(&output.stdout).unwrap_or(Value::Null);
    (output, json)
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
fn given_the_generator_when_run_twice_then_the_capture_is_the_committed_one() {
    for run in ["first", "second"] {
        let out = workdir(run);
        let output = generator(&["--out", text(&out)]);
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        for name in ["capture.pcap", "truth.json"] {
            let generated = std::fs::read(out.join(PROTOCOL).join(name)).expect("read the generated file");
            let committed = std::fs::read(corpus_dir().join(PROTOCOL).join(name)).expect("read the committed file");
            assert!(generated == committed, "{run} run: {name} differs from the corpus");
        }
    }
}

#[test]
fn given_the_corpus_when_inferring_then_it_finds_datagrams_and_three_request_types() {
    let (_, summary) = infer(&capture());
    assert!(summary.contains("Framing (client to device): datagram"), "{summary}");
    assert!(
        summary.contains("Message types: 6 (3 requests, 3 responses)"),
        "{summary}"
    );
}

#[test]
fn given_the_corpus_when_inferring_then_the_request_id_is_echo_and_the_value_length_is_size() {
    let (_, summary) = infer(&capture());
    assert!(summary.contains("echo 4"), "{summary}");
    assert!(summary.contains("size 3"), "{summary}");
}

#[test]
fn given_the_inferred_spec_when_measuring_fidelity_then_it_passes_90_percent_with_n3_measured() {
    let (spec, _) = infer(&capture());
    let (output, json) = fidelity(&spec, &["--min-percent", "90"]);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let n3 = json["total"]["n3"]["percent"].as_f64().expect("N3 is measured");
    assert!(n3 >= 90.0, "N3 is {n3:.1}%");
}

#[test]
fn given_a_udp_recording_when_inferred_then_the_framing_is_datagram() {
    let mut writer =
        RecordingWriter::with_transport(Vec::new(), DeviceRole::Server, RecordingTransport::Udp).expect("writer");
    // Pedido de 6 bytes (id + opcode + valor) e resposta de 5, repetidos com ids diferentes.
    for n in 0u32..24 {
        let mut request = n.to_be_bytes().to_vec();
        request.extend_from_slice(&[0x01, 0xAA]);
        let mut reply = n.to_be_bytes().to_vec();
        reply.push(0x00);
        for (direction, payload) in [(Direction::ToDevice, request), (Direction::FromDevice, reply)] {
            writer
                .write_record(&Record {
                    session: 1,
                    timestamp_ns: 1_000 + u64::from(n) * 2_000 + u64::from(direction == Direction::FromDevice),
                    direction,
                    payload,
                })
                .expect("record");
        }
    }
    let recording = workdir("udp-recording").join("session.cmzrelay");
    std::fs::write(&recording, writer.into_inner()).expect("write the recording");

    let (_, summary) = infer(&recording);
    assert!(summary.contains("datagram"), "{summary}");
}

/// Encerra o simulador mesmo que o teste falhe.
struct Simulator(std::process::Child);

impl Drop for Simulator {
    fn drop(&mut self) {
        self.0.kill().ok(); // o processo pode já ter saído
        self.0.wait().ok();
    }
}

#[test]
fn given_a_get_repeated_after_400_ms_when_simulating_then_the_same_bytes_return_as_a_retransmission() {
    let (spec, _) = infer(&capture());
    let log = workdir("retransmission").join("sim.jsonl");
    let port = {
        let probe = std::net::UdpSocket::bind("127.0.0.1:0").expect("a free port");
        probe.local_addr().expect("local address").port()
    };
    let child = Command::new(env!("CARGO_BIN_EXE_camazotz"))
        .args(["simulate", "--spec", text(&spec), "--recording", text(&capture())])
        .args(["--role", "server", "--listen", &format!("127.0.0.1:{port}")])
        .args(["--timing", "none", "--log", text(&log)])
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("start the simulator");
    let _simulator = Simulator(child);

    let client = std::net::UdpSocket::bind("127.0.0.1:0").expect("client socket");
    client.connect(("127.0.0.1", port)).expect("connect");
    client
        .set_read_timeout(Some(std::time::Duration::from_millis(200)))
        .expect("read timeout");
    // GET da tabela 1, linha 1, com um id que a gravação não tem.
    let request = [1u8, 0xDE, 0xAD, 0xBE, 0xEF, 1, 1, 0, 1];
    let mut buffer = [0u8; 256];
    // O processo ainda abre o socket: repete o primeiro pedido até haver resposta.
    let first = (0..50)
        .find_map(|_| {
            client.send(&request).ok(); // porta ainda fechada: o ICMP volta como erro no próximo recv
            let answer = client.recv(&mut buffer).ok().map(|length| buffer[..length].to_vec());
            if answer.is_none() {
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            answer
        })
        .expect("the simulator answers the first GET");
    std::thread::sleep(std::time::Duration::from_millis(400));
    client.send(&request).expect("send the repeat");
    let length = client.recv(&mut buffer).expect("the repeat is answered");
    assert_eq!(&buffer[..length], first.as_slice(), "the repeat gets the same bytes");

    let text = std::fs::read_to_string(&log).expect("read the session log");
    assert!(
        text.contains("\"retransmission\""),
        "the log shows the retransmission: {text}"
    );
}
