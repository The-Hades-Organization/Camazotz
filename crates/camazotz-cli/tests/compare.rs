//! Testes de ponta a ponta do `camazotz compare` sobre o corpus público (`twover` e `textrpc-keyed`).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use camazotz_spec::{BodyKey, DeviceRole, Direction, MessageRole, MessageType, Protocol, Spec, Transport, TypeKey};
use serde_json::Value;

/// Porta do dispositivo no corpus `twover`.
const TWOVER_PORT: u16 = 7600;
const PCAP_HEADER_LEN: usize = 24;
const PCAP_RECORD_HEADER_LEN: usize = 16;
const ETHERNET_HEADER_LEN: usize = 14;

fn corpus() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus")
}

fn twover(version: &str) -> PathBuf {
    corpus().join("twover").join(version).join("capture.pcap")
}

/// Diretório de trabalho próprio de cada teste, dentro do alvo de build.
fn workdir(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("compare-e2e").join(name);
    std::fs::create_dir_all(&dir).expect("create the test work directory");
    dir
}

fn camazotz(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_camazotz"))
        .args(args)
        .output()
        .expect("run the camazotz binary")
}

fn as_str(path: &Path) -> &str {
    path.to_str().expect("test paths are UTF-8")
}

fn exit_code(output: &Output) -> i32 {
    output.status.code().expect("the process exited with a code")
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn infer(capture: &Path, dir: &Path, name: &str) -> PathBuf {
    let spec = dir.join(format!("{name}.json"));
    let output = camazotz(&["infer", as_str(capture), "-o", as_str(&spec)]);
    assert!(output.status.success(), "infer failed: {}", stderr(&output));
    spec
}

/// Roda `compare --json` e devolve o código de saída e o documento.
fn compare_json(old: &Path, new: &Path, extra: &[&str]) -> (i32, Value) {
    let mut args = vec!["compare", "--old", as_str(old), "--new", as_str(new), "--json"];
    args.extend_from_slice(extra);
    let output = camazotz(&args);
    let document = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("compare wrote no JSON ({error}): {}", stderr(&output)));
    (exit_code(&output), document)
}

fn changes(document: &Value) -> &Vec<Value> {
    document["changes"].as_array().expect("the document has a change list")
}

/// Identidade de uma mudança: tipo da mudança, tipo da mensagem, deslocamento ou aresta, e se quebra.
type ChangeKey = (
    String,
    Option<String>,
    Option<u64>,
    Option<String>,
    Option<String>,
    bool,
);

fn key_of(change: &Value) -> ChangeKey {
    let side = if change["old"].is_null() {
        &change["new"]
    } else {
        &change["old"]
    };
    let text = |value: &Value| value.as_str().map(str::to_owned);
    let is_edge = side.get("previous").is_some();
    (
        change["change"].as_str().expect("change kind").to_owned(),
        if is_edge { None } else { text(&change["type"]) },
        side.get("offset").and_then(Value::as_u64),
        text(&side["previous"]),
        text(&side["next"]),
        change["breaking"].as_bool().expect("breaking flag"),
    )
}

fn keys(document: &Value, skip_uncertain: bool) -> BTreeSet<ChangeKey> {
    changes(document)
        .iter()
        .filter(|change| !(skip_uncertain && change["uncertain"].as_bool() == Some(true)))
        .map(key_of)
        .collect()
}

fn truth_keys() -> BTreeSet<ChangeKey> {
    let text = std::fs::read_to_string(corpus().join("twover/truth.json")).expect("read truth.json");
    let truth: Value = serde_json::from_str(&text).expect("truth.json is JSON");
    truth["changes"]
        .as_array()
        .expect("truth.json lists changes")
        .iter()
        .map(|change| {
            let text = |name: &str| change[name].as_str().map(str::to_owned);
            (
                text("change").expect("change kind"),
                text("type"),
                change["offset"].as_u64(),
                text("previous"),
                text("next"),
                change["breaking"].as_bool().expect("breaking flag"),
            )
        })
        .collect()
}

/// Todas as mudanças do gabarito são reportadas e nenhuma outra mudança não incerta aparece.
fn assert_matches_truth(document: &Value) {
    let reported = keys(document, true);
    let truth = truth_keys();
    let missing: Vec<_> = truth.difference(&reported).collect();
    assert!(
        missing.is_empty(),
        "changes in truth.json that compare did not report: {missing:?}"
    );
    let extra: Vec<_> = reported.difference(&truth).collect();
    assert!(extra.is_empty(), "changes not in truth.json: {extra:?}");
}

#[test]
fn comparing_a_specification_with_itself_reports_no_change() {
    let dir = workdir("self");
    let spec = infer(&twover("v1"), &dir, "v1");
    for extra in [&[][..], &["--fail-on-change", "any"][..]] {
        let (code, document) = compare_json(&spec, &spec, extra);
        assert_eq!(code, 0, "no change must exit 0 even with --fail-on-change any");
        assert!(changes(&document).is_empty());
    }
}

#[test]
fn twover_captures_report_the_changes_of_the_ground_truth() {
    let (code, document) = compare_json(&twover("v1"), &twover("v2"), &["--fail-on-change", "breaking"]);
    assert_eq!(code, 3, "breaking changes with --fail-on-change breaking must exit 3");
    assert_eq!(document["format"], "camazotz-compare");
    assert_matches_truth(&document);
}

#[test]
fn twover_without_the_gate_flag_exits_zero_with_changes() {
    let (code, document) = compare_json(&twover("v1"), &twover("v2"), &[]);
    assert_eq!(code, 0);
    assert!(document["summary"]["breaking"].as_u64().expect("breaking count") > 0);
}

#[test]
fn inferred_specifications_give_the_same_changes_as_the_captures() {
    let dir = workdir("specs");
    let old = infer(&twover("v1"), &dir, "v1");
    let new = infer(&twover("v2"), &dir, "v2");
    let (_, from_specs) = compare_json(&old, &new, &[]);
    let (_, from_captures) = compare_json(&twover("v1"), &twover("v2"), &[]);
    assert_eq!(changes(&from_specs), changes(&from_captures));
    assert_eq!(from_specs["old"]["source"], "specification");
    assert_eq!(from_captures["old"]["source"], "capture");
}

/// A mudança vista do outro lado: adição vira remoção e o resto fica igual (a `breaking` não entra: o tipo removido
/// quebra só quando é um pedido).
fn mirrored(key: &ChangeKey) -> (String, Option<String>, Option<u64>, Option<String>, Option<String>) {
    let kind = key
        .0
        .replace("_added", "_\u{0}")
        .replace("_removed", "_added")
        .replace("_\u{0}", "_removed");
    (kind, key.1.clone(), key.2, key.3.clone(), key.4.clone())
}

#[test]
fn swapping_old_and_new_mirrors_the_changes() {
    let (_, forward) = compare_json(&twover("v1"), &twover("v2"), &[]);
    let (_, backward) = compare_json(&twover("v2"), &twover("v1"), &[]);
    let expected: BTreeSet<_> = keys(&forward, false)
        .iter()
        .filter(|key| !key.0.starts_with("field_") && !key.0.starts_with("constant_"))
        .map(mirrored)
        .collect();
    let actual: BTreeSet<_> = keys(&backward, false)
        .iter()
        .filter(|key| !key.0.starts_with("field_") && !key.0.starts_with("constant_"))
        .map(|key| (key.0.clone(), key.1.clone(), key.2, key.3.clone(), key.4.clone()))
        .collect();
    assert_eq!(actual, expected);
    assert_eq!(forward["summary"]["types_added"], backward["summary"]["types_removed"]);
    assert_eq!(forward["summary"]["types_removed"], backward["summary"]["types_added"]);
}

/// Um pacote de uma captura pcap Ethernet: cabeçalho de registro mais bytes do quadro.
struct Packet {
    record: Vec<u8>,
    source_port: u16,
    destination_port: u16,
}

fn read_packets(path: &Path) -> (Vec<u8>, Vec<Packet>) {
    let blob = std::fs::read(path).expect("read the pcap");
    let header = blob[..PCAP_HEADER_LEN].to_vec();
    let mut packets = Vec::new();
    let mut position = PCAP_HEADER_LEN;
    while position < blob.len() {
        let length_bytes = &blob[position + 8..position + 12];
        let captured = u32::from_le_bytes(length_bytes.try_into().expect("four bytes")) as usize;
        let end = position + PCAP_RECORD_HEADER_LEN + captured;
        let frame = &blob[position + PCAP_RECORD_HEADER_LEN..end];
        let ip = &frame[ETHERNET_HEADER_LEN..];
        let tcp = &ip[usize::from(ip[0] & 0x0F) * 4..];
        packets.push(Packet {
            record: blob[position..end].to_vec(),
            source_port: u16::from_be_bytes([tcp[0], tcp[1]]),
            destination_port: u16::from_be_bytes([tcp[2], tcp[3]]),
        });
        position = end;
    }
    (header, packets)
}

fn write_packets(path: &Path, header: &[u8], packets: &[&Packet]) {
    let mut blob = header.to_vec();
    for packet in packets {
        blob.extend_from_slice(&packet.record);
    }
    std::fs::write(path, blob).expect("write the pcap");
}

/// Par de portas de uma conexão, sem importar o sentido.
fn connection(packet: &Packet) -> (u16, u16) {
    (
        packet.source_port.min(packet.destination_port),
        packet.source_port.max(packet.destination_port),
    )
}

/// Conexões na ordem em que aparecem na captura.
fn sessions_in_order(packets: &[Packet]) -> Vec<(u16, u16)> {
    let mut order = Vec::new();
    for packet in packets {
        if !order.contains(&connection(packet)) {
            order.push(connection(packet));
        }
    }
    order
}

#[test]
fn two_halves_of_twover_one_version_have_no_breaking_change() {
    let dir = workdir("same-version");
    let (header, packets) = read_packets(&twover("v1"));
    let order = sessions_in_order(&packets);
    assert!(
        order.len() >= 8,
        "twover has two groups of sessions with the same structure"
    );
    // Cada metade leva várias sessões inteiras: o infer acha as chaves reais e a amostra de cada campo é parecida.
    let first_sessions: Vec<(u16, u16)> = order[..order.len() / 2].to_vec();
    let second_sessions: Vec<(u16, u16)> = order[order.len() / 2..].to_vec();
    let half = |wanted: &[(u16, u16)]| -> Vec<&Packet> {
        packets
            .iter()
            .filter(|packet| wanted.contains(&connection(packet)))
            .collect()
    };
    let first = dir.join("first.pcap");
    let second = dir.join("second.pcap");
    write_packets(&first, &header, &half(&first_sessions));
    write_packets(&second, &header, &half(&second_sessions));
    let (code, document) = compare_json(&first, &second, &["--fail-on-change", "breaking"]);
    assert_eq!(code, 0, "unexpected breaking changes: {:#}", document["changes"]);
    assert_eq!(document["summary"]["breaking"], 0);
}

#[test]
fn two_halves_of_a_keyed_text_capture_keep_the_same_types() {
    let dir = workdir("same-version-keyed");
    let (header, packets) = read_packets(&corpus().join("textrpc-keyed/capture.pcap"));
    // O corpus tem duas sessões: cada uma é cortada ao meio, e cada captura leva uma metade de cada. Uma sessão sozinha
    // faria o infer escolher como chave um token com endereço:porta.
    let mut first_half: Vec<&Packet> = Vec::new();
    let mut second_half: Vec<&Packet> = Vec::new();
    for session in sessions_in_order(&packets) {
        let own: Vec<&Packet> = packets.iter().filter(|packet| connection(packet) == session).collect();
        let (head, tail) = own.split_at(own.len() / 2);
        first_half.extend_from_slice(head);
        second_half.extend_from_slice(tail);
    }
    let first = dir.join("first.pcap");
    let second = dir.join("second.pcap");
    write_packets(&first, &header, &first_half);
    write_packets(&second, &header, &second_half);
    let (_, document) = compare_json(&first, &second, &[]);
    // Amostra pequena pode mudar a classe inferida de um campo; o que não pode mudar é o conjunto de tipos.
    let type_changes: Vec<&Value> = document["changes"]
        .as_array()
        .expect("changes is a list")
        .iter()
        .filter(|change| {
            matches!(change["change"].as_str(), Some("type_added" | "type_removed")) && change["breaking"] == true
        })
        .collect();
    assert!(
        type_changes.is_empty(),
        "types appeared or disappeared: {type_changes:#?}"
    );
}

#[test]
fn inputs_of_different_transports_exit_one() {
    let dir = workdir("transports");
    let tcp = infer(&twover("v1"), &dir, "tcp");
    let udp = infer(&corpus().join("mgmtudp/capture.pcap"), &dir, "udp");
    let output = camazotz(&["compare", "--old", as_str(&tcp), "--new", as_str(&udp)]);
    assert_eq!(exit_code(&output), 1);
    assert!(
        stderr(&output).contains("cannot compare a tcp and a udp specification"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn a_malformed_json_file_exits_one_and_is_not_read_as_a_capture() {
    let dir = workdir("malformed");
    let broken = dir.join("broken.json");
    std::fs::write(&broken, "{\"protocol\": 1}").expect("write the broken file");
    let output = camazotz(&["compare", "--old", as_str(&broken), "--new", as_str(&twover("v1"))]);
    assert_eq!(exit_code(&output), 1);
    let message = stderr(&output);
    assert!(
        message.contains(&format!("{}: not a specification: ", as_str(&broken))),
        "{message}"
    );
}

#[test]
fn a_capture_without_traffic_in_both_directions_exits_four() {
    let dir = workdir("one-way");
    let (header, packets) = read_packets(&twover("v1"));
    let client_only: Vec<&Packet> = packets.iter().filter(|p| p.destination_port == TWOVER_PORT).collect();
    let one_way = dir.join("one-way.pcap");
    write_packets(&one_way, &header, &client_only);
    let output = camazotz(&["compare", "--old", as_str(&one_way), "--new", as_str(&twover("v2"))]);
    assert_eq!(exit_code(&output), 4, "{}", stderr(&output));
}

/// Duas specs iguais do corpus `tlvkeyed`, a segunda com a chave de segundo nível de um tipo trocada.
#[test]
fn given_specs_equal_but_for_a_second_level_key_when_comparing_then_breaking_fails_the_check() {
    let dir = workdir("tlv-key");
    let capture = corpus().join("tlvkeyed/capture.pcap");
    let old = infer(&capture, &dir, "old");
    let mut spec: Value = serde_json::from_slice(&std::fs::read(&old).expect("read the spec")).expect("spec is JSON");
    let original = spec["tlv_keys"][0]["path"].as_str().expect("a key path").to_owned();
    let moved = "/30/a9";
    spec["tlv_keys"][0]["path"] = Value::from(moved);
    // O nó da chave precisa existir na estrutura do tipo para a spec seguir válida.
    let message = spec["tlv_keys"][0]["message"].clone();
    let structure = spec["structures"]
        .as_array_mut()
        .expect("structures")
        .iter_mut()
        .find(|structure| structure["message"] == message)
        .expect("the structure of the keyed type");
    let nodes = structure["nodes"].as_array_mut().expect("structure nodes");
    let mut node = nodes
        .iter()
        .find(|node| node["path"] == original.as_str())
        .expect("the keyed node")
        .clone();
    node["path"] = Value::from(moved);
    nodes.push(node);
    let new = dir.join("new.json");
    std::fs::write(&new, serde_json::to_vec(&spec).expect("serialize")).expect("write the spec");

    let (same, _) = compare_json(&old, &old, &["--fail-on-change", "breaking"]);
    assert_eq!(same, 0);
    let (code, document) = compare_json(&old, &new, &["--fail-on-change", "breaking"]);
    assert_ne!(code, 0, "{document}");
}

/// Especificação com um pedido por operação no mesmo caminho, separado pelo elemento do corpo.
fn operations_spec(dir: &Path, name: &str, elements: &[&str]) -> PathBuf {
    let mut spec = Spec::new(Protocol {
        name: "demo".to_owned(),
        transport: Transport::Tcp,
        device_role: DeviceRole::Server,
        port: None,
        decryption: None,
    });
    for element in elements {
        let id = format!("to_device.key_/svc#{element}");
        spec.messages.push(MessageType {
            id: id.clone(),
            opcode: None,
            type_key: Some(TypeKey {
                index: 1,
                separator: b' ',
                value: "/svc".to_owned(),
            }),
            direction: Direction::ClientToDevice,
            role: MessageRole::Request,
            responds_to: None,
            responds_to_also: Vec::new(),
            answered_opcodes: Vec::new(),
            fidelity: None,
            initiative: None,
            segmentation: None,
            fields: Vec::new(),
        });
        spec.body_keys.push(BodyKey {
            message: id,
            element: (*element).to_owned(),
        });
    }
    let path = dir.join(format!("{name}.json"));
    std::fs::write(&path, spec.to_json().expect("serialize the specification")).expect("write the specification");
    path
}

#[test]
fn given_an_operation_removed_from_a_shared_path_when_failing_on_breaking_then_it_fails() {
    let dir = workdir("body-element");
    let old = operations_spec(&dir, "old", &["A", "B", "C"]);
    let new = operations_spec(&dir, "new", &["A", "B", "D"]);
    let (code, document) = compare_json(&old, &new, &["--fail-on-change", "breaking"]);
    assert_ne!(code, 0);
    let listed: Vec<(&str, &str)> = changes(&document)
        .iter()
        .map(|change| {
            (
                change["change"].as_str().expect("change kind"),
                change["type"].as_str().expect("type"),
            )
        })
        .collect();
    assert_eq!(
        listed,
        [
            ("type_removed", "client_to_device request key=/svc+body=C"),
            ("type_added", "client_to_device request key=/svc+body=D"),
        ]
    );
}
