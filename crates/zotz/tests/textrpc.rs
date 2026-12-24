//! Ponta a ponta sobre o corpus sintético `textrpc` (texto/híbrido, o dispositivo disca para o servidor).

mod diff_listening;

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::Value;

const CAPTURE: &str = "../../corpus/textrpc/capture.pcap";
const END: u8 = 0x04;
/// Tempo máximo esperando o simulador discar ou responder.
const WAIT: Duration = Duration::from_secs(15);
/// Primeiro id de transação usado nos pedidos novos, fora dos que a captura traz.
const FIRST_NEW_ID: u32 = 500;
/// Primeira porta efêmera dos pedidos novos, diferente da gravada.
const FIRST_NEW_PORT: u32 = 61000;

fn capture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(CAPTURE)
}

fn workdir(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("textrpc-e2e").join(name);
    std::fs::create_dir_all(&dir).expect("create the test work directory");
    dir
}

fn zotz(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_zotz"))
        .args(args)
        .output()
        .expect("run the zotz binary")
}

fn text(path: &Path) -> &str {
    path.to_str().expect("test paths are UTF-8")
}

fn infer(dir: &Path) -> Value {
    let spec = dir.join("spec.json");
    let output = zotz(&["infer", text(&capture()), "--role", "client", "-o", text(&spec)]);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    serde_json::from_slice(&std::fs::read(spec).expect("read the spec")).expect("the spec is JSON")
}

/// Payloads TCP do pcap clássico com Ethernet/IPv4, um quadro por pacote (o formato do corpus).
fn payloads() -> Vec<Vec<u8>> {
    let data = std::fs::read(capture()).expect("read the corpus capture");
    let word = |at: usize| u32::from_le_bytes(data[at..at + 4].try_into().expect("four bytes")) as usize;
    let (mut at, mut out) = (24, Vec::new());
    while at + 16 <= data.len() {
        let length = word(at + 8);
        let frame = &data[at + 16..at + 16 + length];
        at += 16 + length;
        let tcp = &frame[14 + usize::from(frame[14] & 0x0f) * 4..];
        let payload = &tcp[usize::from(tcp[12] >> 4) * 4..];
        if !payload.is_empty() {
            out.push(payload.to_vec());
        }
    }
    out
}

/// O pedido gravado com id de transação e porta efêmera novos (mesmo tamanho, para casar com o gravado).
fn renewed(request: &[u8], serial: u32) -> Vec<u8> {
    let mut parts: Vec<Vec<u8>> = request.split(|byte| *byte == 0).map(<[u8]>::to_vec).collect();
    parts[0] = [&[0x01][..], format!("{:06}", FIRST_NEW_ID + serial).as_bytes()].concat();
    parts[1] = format!("192.0.2.10:{}", FIRST_NEW_PORT + serial).into_bytes();
    parts.join(&0)
}

fn path_of(message: &[u8]) -> String {
    let token = message
        .split(|byte| *byte == 0)
        .nth(3)
        .expect("the path is the fourth token");
    String::from_utf8_lossy(token).into_owned()
}

fn read_message(stream: &mut TcpStream) -> Vec<u8> {
    let mut message = Vec::new();
    let mut byte = [0u8; 1];
    while message.last() != Some(&END) {
        stream
            .read_exact(&mut byte)
            .expect("the simulator answers within the timeout");
        message.push(byte[0]);
    }
    message
}

struct Simulator(Child);

impl Drop for Simulator {
    fn drop(&mut self) {
        self.0.kill().expect("stop the simulator");
        self.0.wait().expect("reap the simulator");
    }
}

#[test]
fn infer_finds_the_framing_the_types_by_path_and_the_dynamic_classes() {
    let spec = infer(&workdir("infer"));
    let messages = spec["messages"].as_array().expect("messages");
    let requests: Vec<&Value> = messages.iter().filter(|m| m["role"] == "request").collect();
    let keys: BTreeSet<&str> = requests
        .iter()
        .filter_map(|m| m["type_key"]["value"].as_str())
        .collect();
    assert_eq!(requests.len(), 12, "one request type per resource path");
    assert_eq!(keys.len(), 12, "every request type has its own path as the key");
    assert_eq!(messages.len(), 24, "12 request types and their 12 response types");
    let classes: BTreeSet<&str> = messages
        .iter()
        .flat_map(|m| m["fields"].as_array().into_iter().flatten())
        .filter_map(|f| f["class"].as_str())
        .collect();
    for class in ["counter", "echo", "volatile", "size"] {
        assert!(classes.contains(class), "no `{class}` field was inferred: {classes:?}");
    }
}

#[test]
fn infer_reports_the_ascii_length_framing() {
    let dir = workdir("infer-framing");
    let output = zotz(&[
        "infer",
        text(&capture()),
        "--role",
        "client",
        "-o",
        text(&dir.join("s.json")),
    ]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("ASCII decimal length"), "unexpected summary: {stdout}");
}

#[test]
fn coverage_of_the_capture_by_its_own_spec_is_measured() {
    let dir = workdir("coverage");
    infer(&dir);
    let output = zotz(&[
        "coverage",
        "--spec",
        text(&dir.join("spec.json")),
        text(&capture()),
        "--role",
        "client",
        "--json",
    ]);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let report: Value = serde_json::from_slice(&output.stdout).expect("JSON report");
    let percent = report["explained_percent"].as_f64().expect("a percentage");
    assert!(percent >= 95.0, "only {percent}% of the messages are explained");
}

#[test]
fn simulator_answers_a_new_request_of_every_type_in_loopback() {
    let dir = workdir("simulate");
    infer(&dir);
    let listener = TcpListener::bind("127.0.0.1:0").expect("listen on a free port");
    let port = listener.local_addr().expect("local address").port();
    let child = Command::new(env!("CARGO_BIN_EXE_zotz"))
        .args([
            "simulate",
            "--spec",
            text(&dir.join("spec.json")),
            "--recording",
            text(&capture()),
        ])
        .args(["--role", "client", "--connect", &format!("127.0.0.1:{port}")])
        .args(["--log", text(&dir.join("sim.jsonl"))])
        .stderr(Stdio::null())
        .spawn()
        .expect("start the simulator");
    let _simulator = Simulator(child);
    let (mut stream, _) = listener.accept().expect("the simulator dials the server");
    stream.set_read_timeout(Some(WAIT)).expect("read timeout");

    let payloads = payloads();
    let mut seen = BTreeSet::new();
    let requests = payloads.iter().filter(|m| m.windows(5).any(|w| w == b"\0REQ\0"));
    for (serial, request) in requests.enumerate() {
        if !seen.insert(path_of(request)) {
            continue;
        }
        stream
            .write_all(&renewed(request, u32::try_from(serial).expect("small serial")))
            .expect("send the request");
        let response = read_message(&mut stream);
        assert_eq!(
            path_of(&response),
            path_of(request),
            "the response is of the asked resource"
        );
        assert!(response.windows(5).any(|w| w == b"\0RSP\0"), "it is a response");
    }
    assert_eq!(seen.len(), 12, "every resource path was asked once");
}

/// Data civil (dia, mês, ano) em UTC a partir de dias desde 1970-01-01 (algoritmo de Howard Hinnant).
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z.rem_euclid(146_097);
    let year_of_era = (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    (day, month, year_of_era + era * 400 + i64::from(month <= 2))
}

fn token(message: &[u8], index: usize) -> String {
    let part = message
        .split(|byte| *byte == 0)
        .nth(index)
        .expect("the message has the token");
    String::from_utf8_lossy(part).trim_end_matches('\u{4}').to_string()
}

#[test]
fn simulator_echoes_the_request_id_and_writes_the_current_time_in_variable_width_fields() {
    let dir = workdir("simulate-echo");
    infer(&dir);
    let listener = TcpListener::bind("127.0.0.1:0").expect("listen on a free port");
    let port = listener.local_addr().expect("local address").port();
    let child = Command::new(env!("CARGO_BIN_EXE_zotz"))
        .args([
            "simulate",
            "--spec",
            text(&dir.join("spec.json")),
            "--recording",
            text(&capture()),
        ])
        .args(["--role", "client", "--connect", &format!("127.0.0.1:{port}")])
        .stderr(Stdio::null())
        .spawn()
        .expect("start the simulator");
    let _simulator = Simulator(child);
    let (mut stream, _) = listener.accept().expect("the simulator dials the server");
    stream.set_read_timeout(Some(WAIT)).expect("read timeout");

    let payloads = payloads();
    let mut seen = BTreeSet::new();
    let requests = payloads.iter().filter(|m| m.windows(5).any(|w| w == b"\0REQ\0"));
    for (serial, request) in requests.enumerate() {
        // Os tipos de corpo variável (largura do corpo diferente do gravado) são os que exercitam o campo variável.
        if !seen.insert(path_of(request)) {
            continue;
        }
        let sent = renewed(request, u32::try_from(serial).expect("small serial"));
        stream.write_all(&sent).expect("send the request");
        let response = read_message(&mut stream);
        let before = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after the epoch");

        assert_eq!(token(&response, 0)[1..], token(&sent, 0)[1..], "the id is echoed");
        assert_eq!(token(&response, 1), token(&sent, 1), "the client endpoint is echoed");
        let body = token(&response, 5);
        assert_eq!(
            token(&response, 4),
            format!("{:05}", body.len()),
            "the length matches the body"
        );

        let (day, month, year) = civil_from_days(i64::try_from(before.as_secs() / 86_400).expect("small day count"));
        let today = format!("{day:02}/{month:02}/{year:04}");
        assert_eq!(token(&response, 6), today, "the date is today (UTC)");
        let seconds: Vec<u64> = token(&response, 7)
            .split(':')
            .map(|part| part.parse().expect("digits"))
            .collect();
        let at = seconds[0] * 3600 + seconds[1] * 60 + seconds[2];
        let now = before.as_secs() % 86_400;
        let distance = at.abs_diff(now).min(86_400 - at.abs_diff(now));
        assert!(distance <= 30, "the time {at} is not the current time {now}");
    }
    assert_eq!(seen.len(), 12, "every resource path was asked once");
}

/// `diff` em modo de escuta já esperando os dois dispositivos (anunciou as portas em stderr).
struct ListeningDiff {
    child: Child,
    address_a: String,
    address_b: String,
}

impl ListeningDiff {
    fn start(spec: &Path, extra: &[&str]) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_zotz"))
            .args([
                "diff",
                "--spec",
                text(spec),
                "--requests",
                text(&capture()),
                "--role",
                "client",
            ])
            .args(["--listen-a", "127.0.0.1:0", "--listen-b", "127.0.0.1:0", "--json"])
            .args(extra)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("start the diff");
        // O diff avisa em stderr que abriu as portas; só então os dispositivos discam.
        let (address_a, address_b) = diff_listening::addresses(&mut child);
        Self {
            child,
            address_a,
            address_b,
        }
    }

    fn finish(self) -> std::process::Output {
        self.child.wait_with_output().expect("wait for the diff")
    }
}

#[test]
fn diff_listen_without_the_active_flag_refuses_and_opens_nothing() {
    let dir = workdir("listen-refused");
    infer(&dir);
    let output = zotz(&[
        "diff",
        "--spec",
        text(&dir.join("spec.json")),
        "--requests",
        text(&capture()),
        "--role",
        "client",
        "--listen-a",
        "127.0.0.1:0",
        "--listen-b",
        "127.0.0.1:0",
    ]);
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--allow-active"), "unexpected message: {stderr}");
}

/// Dispositivo sintético que responde espelhando o pedido (mesmo id, mesmo corpo), ou com um id errado.
fn dial_mirror(address: &str, wrong_echo: bool) -> std::thread::JoinHandle<()> {
    let address = address.to_string();
    std::thread::spawn(move || {
        let mut stream = TcpStream::connect(address).expect("dial the diff");
        stream.set_read_timeout(Some(WAIT)).expect("read timeout");
        while let Some(request) = try_read_message(&mut stream) {
            let mut parts: Vec<Vec<u8>> = request.split(|byte| *byte == 0).map(<[u8]>::to_vec).collect();
            if wrong_echo {
                parts[0] = b"\x01999999".to_vec();
            }
            parts[2] = b"RSP".to_vec();
            if stream.write_all(&parts.join(&0)).is_err() {
                return;
            }
        }
    })
}

fn try_read_message(stream: &mut TcpStream) -> Option<Vec<u8>> {
    let mut message = Vec::new();
    let mut byte = [0u8; 1];
    while message.last() != Some(&END) {
        stream.read_exact(&mut byte).ok()?;
        message.push(byte[0]);
    }
    Some(message)
}

fn listen_report(name: &str, wrong_echo_on_b: bool) -> Value {
    let dir = workdir(name);
    infer(&dir);
    let diff = ListeningDiff::start(&dir.join("spec.json"), &["--allow-active"]);
    let devices = [
        dial_mirror(&diff.address_a, false),
        dial_mirror(&diff.address_b, wrong_echo_on_b),
    ];
    let output = diff.finish();
    for device in devices {
        device.join().expect("the device ends cleanly");
    }
    assert!(output.status.code().is_some_and(|code| code <= 1), "{output:?}");
    serde_json::from_slice(&output.stdout).expect("JSON report")
}

#[test]
fn diff_listen_sends_every_recorded_request_to_both_devices_that_dial_in() {
    let report = listen_report("listen-run", false);
    let requests = payloads()
        .iter()
        .filter(|m| m.windows(5).any(|w| w == b"\0REQ\0"))
        .count();
    assert_eq!(report["total"].as_u64(), Some(requests as u64), "{report}");
    assert!(report["equivalent_percent"].is_number(), "{report}");
}

#[test]
fn diff_listen_between_two_simulators_of_the_same_recording_is_fully_equivalent() {
    let dir = workdir("listen-simulators");
    infer(&dir);
    let spec = dir.join("spec.json");
    let diff = ListeningDiff::start(&spec, &["--allow-active"]);
    let dial = |address: &str| {
        Simulator(
            Command::new(env!("CARGO_BIN_EXE_zotz"))
                .args(["simulate", "--spec", text(&spec), "--recording", text(&capture())])
                .args(["--role", "client", "--connect", address])
                // Sem atraso de resposta: o teste mede equivalência, não ritmo.
                .args(["--timing", "none"])
                .stderr(Stdio::null())
                .spawn()
                .expect("start the simulator"),
        )
    };
    let _simulators = [dial(&diff.address_a), dial(&diff.address_b)];
    let output = diff.finish();
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout).expect("JSON report");
    assert!(report["total"].as_u64().is_some_and(|total| total > 0), "{report}");
    assert_eq!(report["equivalent_percent"].as_f64(), Some(100.0), "{report}");
}

/// O corpo de `/Time/Sync` traz a hora: a gravação tem a da época e o simulador escreve a de agora.
#[test]
fn fidelity_accepts_the_current_time_inside_a_recorded_json_body() {
    let dir = workdir("fidelity-body-time");
    infer(&dir);
    let spec = dir.join("spec.json");
    let output = zotz(&[
        "fidelity",
        "--spec",
        text(&spec),
        text(&capture()),
        "--role",
        "client",
        "--json",
    ]);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let report: Value = serde_json::from_slice(&output.stdout).expect("JSON report");
    let n1 = &report["total"]["n1"];
    assert!(n1["applicable"].as_u64().is_some_and(|total| total > 0), "{n1}");
    assert_eq!(n1["passed"], n1["applicable"], "{n1}");
}

#[test]
fn diff_listen_with_a_wrong_echo_on_one_device_is_less_equivalent_than_without() {
    let right = listen_report("listen-right-echo", false);
    let wrong = listen_report("listen-wrong-echo", true);
    let percent = |report: &Value| report["equivalent_percent"].as_f64().expect("a percentage");
    // A especificação inferida do corpus ainda não fecha todas as regras; o que importa aqui é que errar o eco pesa.
    assert!(
        percent(&wrong) < percent(&right),
        "wrong {} vs right {}",
        percent(&wrong),
        percent(&right)
    );
    assert!(
        wrong["divergences"]
            .as_array()
            .expect("divergences")
            .iter()
            .any(|d| d["kind"] == "rule" && d["detail"] == "does not repeat the request field"),
        "the wrong echo was not reported: {wrong}"
    );
}
