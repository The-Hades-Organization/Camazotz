//! `camazotz fidelity` ponta a ponta sobre o corpus: o relatório em JSON, o piso de cada nível medido e o `--baseline`.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde_json::Value;

/// Piso do N1 (resposta idêntica ou equivalente) por protocolo, sobre a própria gravação.
const N1_FLOOR_PERCENT: f64 = 90.0;
/// Piso do N1 de cada tipo de pedido do `tlvreplies` (100% medido).
const TLVREPLIES_N1_FLOOR_PERCENT: f64 = 95.0;
/// A sessão única do `textrpc-real` mede 57,8% hoje: parte das respostas gravadas é tipada como mensagem espontânea
/// pela inferência, então a troca fica sem resposta gravada. O piso fixa o que existe para a medida não regredir; ele
/// sobe quando a inferência melhorar.
const TEXTRPC_REAL_N1_FLOOR_PERCENT: f64 = 50.0;

/// O `bannerbin` mede 22,6% de N1 hoje; o piso fixa o que existe para a medida não regredir.
const BANNERBIN_N1_FLOOR_PERCENT: f64 = 20.0;

fn corpus(protocol: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../corpus")
        .join(protocol);
    ["capture.pcap", "single-session.cmzrelay"]
        .into_iter()
        .map(|name| dir.join(name))
        .find(|path| path.exists())
        .unwrap_or_else(|| panic!("no capture in the {protocol} corpus"))
}

/// Diretório próprio de cada chamada (processo e contador): o `CARGO_TARGET_TMPDIR` pode ser compartilhado com outras
/// execuções, e um caminho fixo deixaria um teste ler o `spec.json` que outro está escrevendo.
fn workdir(name: &str) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let unique = format!("{}-{}-{name}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("fidelity-e2e").join(unique);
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

fn infer(protocol: &str) -> (PathBuf, PathBuf) {
    let capture = corpus(protocol);
    let spec = workdir(&format!("infer-{protocol}")).join("spec.json");
    let output = camazotz(&["infer", text(&capture), "-o", text(&spec)]);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    (spec, capture)
}

fn report(spec: &Path, capture: &Path, extra: &[&str]) -> (Output, Value) {
    let mut args = vec!["fidelity", "--spec", text(spec), text(capture), "--json"];
    args.extend_from_slice(extra);
    let output = camazotz(&args);
    let json = serde_json::from_slice(&output.stdout).unwrap_or(Value::Null);
    (output, json)
}

fn percent(report: &Value, level: &str) -> Option<f64> {
    report["total"][level]["percent"].as_f64()
}

fn assert_floor(protocol: &str, floor: f64) {
    let (spec, capture) = infer(protocol);
    let (output, json) = report(&spec, &capture, &[]);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert_eq!(json["mode"], "simulator");
    let n1 = percent(&json, "n1").unwrap_or_else(|| panic!("{protocol}: N1 was not measured"));
    assert!(n1 >= floor, "{protocol}: N1 is {n1:.1}%");
}

#[test]
fn modbus_reaches_the_n1_floor() {
    assert_floor("modbus", N1_FLOOR_PERCENT);
}

/// Piso do N1 medido no `mqtt`: 98,1%. A medida não tem acaso, então o piso é o valor medido, arredondado para baixo.
const MQTT_N1_FLOOR_PERCENT: f64 = 98.0;
/// Piso do N2 (estado e resposta do simulador conferem) medido no `mqtt`: 84% hoje; o piso deixa folga para ruído.
const MQTT_N2_FLOOR_PERCENT: f64 = 80.0;
/// Piso do N2 do `dns` (100% medido).
const DNS_N2_FLOOR_PERCENT: f64 = 90.0;

/// O `dns` tem uma resposta gravada para cada consulta: toda troca pareia e a fidelidade passa do piso em N1 e N2.
/// O tipo da resposta não pode depender do QNAME (região de tamanho variável) para casar com o simulador.
#[test]
fn dns_pairs_every_response_and_reaches_the_floors() {
    assert_floor("dns", N1_FLOOR_PERCENT);
    let (spec, capture) = infer("dns");
    let (_, json) = report(&spec, &capture, &[]);
    let n2 = percent(&json, "n2").unwrap_or_else(|| panic!("dns: N2 was not measured"));
    assert!(n2 >= DNS_N2_FLOOR_PERCENT, "dns: N2 is {n2:.1}%");
    assert_eq!(json["unpaired"].as_u64(), Some(0), "{json}");
    assert_eq!(json["unclassified"].as_u64(), Some(0), "{json}");
}

/// O `mqtt` mede N1 e N2 reais: as trocas sem resposta gravada ficam declaradas (`unpaired`) e fora do denominador,
/// mas as com resposta têm de ser classificadas e respondidas. Nenhuma fica sem tipo por causa dos bits de flag.
#[test]
fn mqtt_reaches_the_n1_and_n2_floors_with_the_unpaired_exchanges_declared() {
    assert_floor("mqtt", MQTT_N1_FLOOR_PERCENT);
    let (spec, capture) = infer("mqtt");
    let inferred: Value = serde_json::from_slice(&std::fs::read(&spec).unwrap()).unwrap();
    let publish = inferred["messages"]
        .as_array()
        .and_then(|messages| messages.iter().find(|message| message["id"] == "to_device.op_0x30"))
        .expect("the publish request type");
    // Só o PUBLISH com QoS 1 e 2 (0x32, 0x33) recebe PUBACK; o de QoS 0 (0x30) não.
    assert_eq!(
        publish["answered_opcodes"],
        serde_json::json!([0x32, 0x33]),
        "{publish}"
    );
    let (output, json) = report(&spec, &capture, &[]);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert_eq!(json["unclassified"].as_u64(), Some(0), "{json}");
    let exchanges = json["exchanges"].as_u64().expect("exchanges is a number");
    let unpaired = json["unpaired"].as_u64().expect("unpaired is a number");
    let applicable = json["total"]["n1"]["applicable"]
        .as_u64()
        .expect("applicable is a number");
    let n2 = percent(&json, "n2").unwrap_or_else(|| panic!("mqtt: N2 was not measured"));
    assert!(n2 >= MQTT_N2_FLOOR_PERCENT, "mqtt: N2 is {n2:.1}%");
    assert!(
        unpaired > 0,
        "the exchanges with no recorded response are declared: {json}"
    );
    assert_eq!(
        applicable + unpaired,
        exchanges,
        "every exchange is either measured or declared: {json}"
    );
}

/// Um `simulate` em execução, encerrado ao sair do escopo mesmo com o teste falhando.
struct Served(std::process::Child);

impl Drop for Served {
    fn drop(&mut self) {
        // O processo pode já ter saído; não há o que fazer com o erro.
        self.0.kill().ok();
        self.0.wait().ok();
    }
}

/// O id do PUBLISH vem depois do tópico, de largura dada pelo comprimento: a confirmação tem de repetir o id que
/// chegar, com tópicos de outros tamanhos e payload mais curto que os gravados.
#[test]
fn mqtt_echoes_a_new_publish_id_after_a_topic_of_any_length() {
    let (spec, capture) = infer("mqtt");
    let log = workdir("mqtt-echo").join("session.jsonl");
    let mut child = Command::new(env!("CARGO_BIN_EXE_camazotz"))
        .args(["simulate", "--spec", text(&spec), "--recording", text(&capture)])
        .args(["--listen", "127.0.0.1:0", "--timing", "none", "--log", text(&log)])
        .stderr(Stdio::piped())
        .spawn()
        .expect("run the camazotz binary");
    let stderr = BufReader::new(child.stderr.take().expect("stderr is piped"));
    let _served = Served(child);
    let address = stderr
        .lines()
        .map(|line| line.expect("stderr is UTF-8"))
        .find_map(|line| {
            let rest = line.strip_prefix("simulator listening on ")?;
            rest.split_whitespace().next().map(str::to_owned)
        })
        .expect("the simulator announces its address");
    let mut client = TcpStream::connect(address).expect("connect to the simulator");
    client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();

    let with_length = |bytes: &[u8]| [&u16::try_from(bytes.len()).unwrap().to_be_bytes()[..], bytes].concat();
    let packet = |kind: u8, body: Vec<u8>| [vec![kind, u8::try_from(body.len()).unwrap()], body].concat();
    let mut ask = |request: Vec<u8>| {
        client.write_all(&request).expect("send the request");
        let mut answer = [0u8; 4];
        client.read_exact(&mut answer).expect("read the acknowledgement");
        answer
    };
    let connect = [with_length(b"MQTT"), vec![4, 2, 0, 60], with_length(b"sim-client-00")].concat();
    assert_eq!(ask(packet(0x10, connect))[0], 0x20);
    for (topic, id) in [
        (&b"plant/line1/temp"[..], 0x1234u16),
        (b"a/b", 0xbeef),
        (b"plant/line1/temperature-long", 0x0007),
    ] {
        let body = [with_length(topic), id.to_be_bytes().to_vec(), br#"{"v":21.5}"#.to_vec()].concat();
        let [high, low] = id.to_be_bytes();
        assert_eq!(ask(packet(0x32, body)), [0x40, 0x02, high, low], "id {id:#06x}");
    }
}

/// Respostas que dividem a tag externa e só se distinguem pelo segundo nível: cada tipo de pedido tem de ser
/// respondido, não só o dono do primeiro byte.
#[test]
fn tlvreplies_reaches_the_n1_floor_on_every_request_type() {
    let (spec, capture) = infer("tlvreplies");
    let (output, json) = report(&spec, &capture, &[]);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let by_type = json["by_type"].as_array().expect("by_type is a list");
    let requests: Vec<&Value> = by_type
        .iter()
        .filter(|entry| entry["levels"]["n1"]["applicable"].as_u64().unwrap_or(0) > 0)
        .collect();
    assert_eq!(requests.len(), 4, "one measured entry per request type: {json}");
    for entry in requests {
        let n1 = entry["levels"]["n1"]["percent"].as_f64().expect("N1 percent");
        assert!(
            n1 >= TLVREPLIES_N1_FLOOR_PERCENT,
            "{}: N1 is {n1:.1}%",
            entry["message_type"]
        );
    }
}

#[test]
fn crcframe_reaches_the_n1_floor() {
    assert_floor("crcframe", N1_FLOOR_PERCENT);
}

/// Dispositivo que fala primeiro: os pedidos são os do cliente, e a gravação tem o que reproduzir. N1 mede 22,6% hoje
/// (a abertura de cada rajada de pedidos acerta; o campo de opcode com máscara junta o estado e a leitura num tipo só) e
/// o piso fixa isso. O N4 mede só o que sobra sem pedido (saudação, reporte e as respostas que o pareamento não ligou),
/// por isso mede 58,3% e não mais os 100% de quando toda resposta estava marcada como iniciativa.
#[test]
fn bannerbin_keeps_the_client_direction_as_the_request_direction() {
    let (spec, capture) = infer("bannerbin");
    let spec_json: Value = serde_json::from_slice(&std::fs::read(&spec).unwrap()).unwrap();
    let messages = spec_json["messages"].as_array().expect("messages");
    assert!(!messages.is_empty());
    for message in messages {
        let expected = if message["direction"] == "client_to_device" {
            "request"
        } else {
            "response"
        };
        assert_eq!(message["role"], expected, "{message}");
    }
    let (output, json) = report(&spec, &capture, &[]);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert_eq!(json["mode"], "simulator");
    let n1 = percent(&json, "n1").unwrap_or_else(|| panic!("bannerbin: N1 was not measured"));
    assert!(n1 >= BANNERBIN_N1_FLOOR_PERCENT, "bannerbin: N1 is {n1:.1}%");
    let n4 = percent(&json, "n4").unwrap_or_else(|| panic!("bannerbin: N4 was not measured"));
    assert!(n4 >= 50.0, "bannerbin: N4 is {n4:.1}%");
}

#[test]
fn textrpc_real_keeps_its_n1_floor() {
    assert_floor("textrpc-real", TEXTRPC_REAL_N1_FLOOR_PERCENT);
}

#[test]
fn the_same_seed_repeats_the_measurement() {
    let (spec, capture) = infer("mqtt");
    let first = report(&spec, &capture, &["--seed", "7"]).1;
    let second = report(&spec, &capture, &["--seed", "7"]).1;
    assert_eq!(first, second);
}

#[test]
fn text_output_is_markdown_with_the_levels() {
    let (spec, capture) = infer("modbus");
    let output = camazotz(&["fidelity", "--spec", text(&spec), text(&capture)]);
    assert!(output.status.success());
    let out = String::from_utf8_lossy(&output.stdout);
    assert!(out.contains("N1"), "{out}");
}

#[test]
fn a_baseline_of_the_same_run_shows_no_drop() {
    let (spec, capture) = infer("modbus");
    let (_, json) = report(&spec, &capture, &[]);
    let baseline = workdir("baseline-same").join("baseline.json");
    std::fs::write(&baseline, serde_json::to_vec(&json).unwrap()).unwrap();
    let (output, again) = report(
        &spec,
        &capture,
        &["--baseline", text(&baseline), "--fail-on-regression"],
    );
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert_eq!(again["comparison"]["regressions"], 0);
}

#[test]
fn an_inflated_baseline_is_a_regression_with_exit_3() {
    let (spec, capture) = infer("modbus");
    let (_, mut json) = report(&spec, &capture, &[]);
    json["total"]["n1"]["percent"] = Value::from(101.0);
    let baseline = workdir("baseline-inflated").join("baseline.json");
    std::fs::write(&baseline, serde_json::to_vec(&json).unwrap()).unwrap();
    let (output, again) = report(
        &spec,
        &capture,
        &["--baseline", text(&baseline), "--fail-on-regression"],
    );
    assert_eq!(output.status.code(), Some(3));
    assert!(again["comparison"]["regressions"].as_u64().unwrap() >= 1);
    // Sem a opção, a queda é só relatada.
    let (output, _) = report(&spec, &capture, &["--baseline", text(&baseline)]);
    assert!(output.status.success());
}

#[test]
fn min_percent_zero_always_passes() {
    let (spec, capture) = infer("modbus");
    let (output, _) = report(&spec, &capture, &["--min-percent", "0"]);
    assert!(output.status.success());
}
