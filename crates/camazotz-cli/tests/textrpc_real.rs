//! Ponta a ponta sobre o corpus `textrpc-real`: gravação do relay de uma sessão só, com cabeçalho de largura variável,
//! respostas grandes partidas em blocos de leitura e um handshake que aparece uma vez.
//!
//! O primeiro teste mede e registra a inferência; os demais fixam as metas da v0.1.2: enquadramento, tipos, cobertura,
//! o simulador no papel de dispositivo que disca e o `diff` em escuta entre dois simuladores da mesma gravação.

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::Value;

const RECORDING: &str = "../../corpus/textrpc-real/single-session.cmzrelay";
/// Recursos distintos pedidos na sessão, sem o handshake.
const RESOURCES: usize = 20;
/// Recurso com dois tokens de parâmetro, vazios no primeiro pedido depois do handshake.
const PARAMS_PATH: &str = "/Param/Query";
/// O handshake é um caminho próprio, visto uma vez por sessão.
const HANDSHAKE: usize = 1;
const TARGET_COVERAGE_PERCENT: f64 = 95.0;
/// Byte que fecha cada mensagem.
const END: u8 = 0x04;
/// Tempo máximo esperando o simulador discar ou responder.
const WAIT: Duration = Duration::from_secs(15);
/// Quanto tempo o simulador fica quieto, sem pedido, para provar que não fala primeiro.
const QUIET: Duration = Duration::from_millis(1500);

fn recording() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(RECORDING)
}

fn workdir(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("textrpc-real-e2e")
        .join(name);
    std::fs::create_dir_all(&dir).expect("create the test work directory");
    dir
}

fn text(path: &Path) -> &str {
    path.to_str().expect("test paths are UTF-8")
}

fn camazotz(args: &[&str]) -> std::process::Output {
    let output = Command::new(env!("CARGO_BIN_EXE_camazotz"))
        .args(args)
        .output()
        .expect("run the camazotz binary");
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    output
}

/// O que a inferência e a cobertura dizem sobre a sessão única.
struct Measured {
    /// Linha de enquadramento do sentido pedido (servidor→dispositivo: `client to device`).
    framing_to_device: String,
    framing_from_device: String,
    request_types: usize,
    response_types: usize,
    coverage_percent: f64,
    /// Mensagens que a cobertura examinou (as dos dois sentidos).
    coverage_total: u64,
}

fn framing_line(summary: &str, label: &str) -> String {
    let prefix = format!("Framing ({label}):");
    summary
        .lines()
        .find(|line| line.starts_with(&prefix))
        .unwrap_or("no framing detected")
        .to_string()
}

fn measure(name: &str) -> Measured {
    let dir = workdir(name);
    let spec_path = dir.join("spec.json");
    let inferred = camazotz(&["infer", text(&recording()), "-o", text(&spec_path)]);
    let summary = String::from_utf8_lossy(&inferred.stdout).into_owned();
    let spec: Value = serde_json::from_slice(&std::fs::read(&spec_path).expect("read the spec")).expect("JSON spec");
    let messages = spec["messages"].as_array().expect("messages");
    let request_types = messages.iter().filter(|m| m["role"] == "request").count();

    let coverage = camazotz(&["coverage", "--spec", text(&spec_path), text(&recording()), "--json"]);
    let report: Value = serde_json::from_slice(&coverage.stdout).expect("JSON report");
    Measured {
        framing_to_device: framing_line(&summary, "client to device"),
        framing_from_device: framing_line(&summary, "device to client"),
        request_types,
        response_types: messages.len() - request_types,
        coverage_percent: report["explained_percent"].as_f64().expect("a percentage"),
        coverage_total: report["total"].as_u64().expect("a total"),
    }
}

#[test]
fn baseline_is_recorded_for_the_single_session_recording() {
    let measured = measure("baseline");
    eprintln!("textrpc-real baseline (single session)");
    eprintln!("  server to device: {}", measured.framing_to_device);
    eprintln!("  device to server: {}", measured.framing_from_device);
    eprintln!(
        "  types: {} request, {} response (expected {} resources + {} handshake)",
        measured.request_types, measured.response_types, RESOURCES, HANDSHAKE
    );
    eprintln!("  coverage: {:.1}%", measured.coverage_percent);
    assert!(measured.coverage_percent.is_finite(), "coverage was not measured");
}

/// Os blocos de leitura de um sentido (0 é servidor→dispositivo), concatenados: o fluxo de bytes da sessão.
fn stream(direction: u8) -> Vec<u8> {
    let data = std::fs::read(recording()).expect("read the recording");
    let (mut bytes, mut at) = (Vec::new(), 10);
    while at + 21 <= data.len() {
        let size = u32::from_be_bytes(data[at + 17..at + 21].try_into().expect("four bytes")) as usize;
        if data[at + 16] == direction {
            bytes.extend_from_slice(&data[at + 21..at + 21 + size]);
        }
        at += 21 + size;
    }
    bytes
}

/// As mensagens de um sentido: cada uma vai do `0x01` ao `0x04`.
fn messages(direction: u8) -> Vec<Vec<u8>> {
    let bytes = stream(direction);
    assert_eq!(
        bytes.first(),
        Some(&0x01),
        "the stream starts with the frame start byte"
    );
    assert_eq!(bytes.last(), Some(&END), "the stream ends with the frame end byte");
    bytes.split_inclusive(|byte| *byte == END).map(<[u8]>::to_vec).collect()
}

#[test]
fn framing_cuts_the_0x01_to_0x04_frames_in_both_directions() {
    let measured = measure("framing");
    // O enquadramento é o par 0x01..0x04 ou o tamanho ASCII ancorado, com as mesmas fronteiras: o que prova as
    // fronteiras é a cobertura contar exatamente as mensagens 0x01..0x04 gravadas, nos dois sentidos.
    for line in [&measured.framing_to_device, &measured.framing_from_device] {
        let pair = line.contains("0x01") && line.contains("0x04");
        let anchored_length = line.contains("ASCII decimal length");
        assert!(pair || anchored_length, "unexpected framing: {line}");
    }
    let frames = messages(0).len() + messages(1).len();
    assert_eq!(
        measured.coverage_total, frames as u64,
        "the framing cuts at the 0x01..0x04 boundaries"
    );
    assert_eq!(frames, 2 * 90, "90 request/response pairs");
}

#[test]
fn types_are_the_real_resources_plus_the_handshake() {
    let measured = measure("types");
    let expected = RESOURCES + HANDSHAKE;
    assert_eq!(
        measured.request_types, expected,
        "one request type per resource and the handshake"
    );
    assert_eq!(
        measured.response_types, expected,
        "one response type per resource and the handshake"
    );
}

#[test]
fn coverage_of_the_recording_by_its_own_spec_reaches_the_target() {
    let measured = measure("coverage");
    assert!(
        measured.coverage_percent >= TARGET_COVERAGE_PERCENT,
        "only {:.1}% of the messages are explained",
        measured.coverage_percent
    );
}

#[test]
fn recording_has_the_resources_the_corpus_promises() {
    // Confere o arquivo, não a inferência: 20 recursos mais o handshake, cada um com o caminho entre separadores.
    let data = std::fs::read(recording()).expect("read the recording");
    let mut requests = Vec::new();
    let mut at = 10;
    while at + 21 <= data.len() {
        let size = u32::from_be_bytes(data[at + 17..at + 21].try_into().expect("four bytes")) as usize;
        // Direção 0 é servidor→dispositivo: os blocos concatenados reproduzem o fluxo de pedidos.
        if data[at + 16] == 0 {
            requests.extend_from_slice(&data[at + 21..at + 21 + size]);
        }
        at += 21 + size;
    }
    let paths: BTreeSet<String> = requests
        .split(|byte| *byte == 0x04)
        .filter(|message| !message.is_empty())
        .map(|message| {
            let token = message.split(|byte| *byte == 0).nth(3).expect("path token");
            String::from_utf8_lossy(token).into_owned()
        })
        .collect();
    assert_eq!(paths.len(), RESOURCES + HANDSHAKE, "{paths:?}");
}

/// O token `index` da mensagem (separado por NUL), sem o byte de fim.
fn token(message: &[u8], index: usize) -> String {
    let part = message
        .split(|byte| *byte == 0)
        .nth(index)
        .expect("the message has the token");
    String::from_utf8_lossy(part).trim_end_matches('\u{4}').to_string()
}

/// O token `back` posições antes do fim (0 é a hora): o começo do cabeçalho varia, o fim da mensagem não.
fn token_from_end(message: &[u8], back: usize) -> String {
    let parts: Vec<&[u8]> = message.split(|byte| *byte == 0).collect();
    String::from_utf8_lossy(parts[parts.len() - 1 - back])
        .trim_end_matches('\u{4}')
        .to_string()
}

/// O caminho de um pedido: o id vem colado ao endereço do servidor no primeiro token; depois vêm o endereço do
/// cliente, o papel e o caminho.
fn path_of(message: &[u8]) -> String {
    token(message, 3)
}

/// Caracteres do id de transação (alfanumérico), colado ao que vem depois no primeiro token.
const ID_CHARS: usize = 6;

/// Ordem dos dígitos do contador do id: 0-9, a-z, A-Z.
const BASE62: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";

/// O id de transação de um pedido (os 6 caracteres depois do byte de início).
fn id_of(request: &[u8]) -> String {
    token(request, 0)[1..=ID_CHARS].to_string()
}

/// O endereço:porta do cliente num pedido: o segundo token.
fn endpoint_of(request: &[u8]) -> String {
    token(request, 1)
}

/// Endereço:porta de cliente novo, na forma e na largura do gravado: o último dígito do host e os dígitos da porta,
/// menos o primeiro, giram três casas. Continua um endpoint válido (o último octeto de 0 a 9 vira 3 a 2, a porta
/// fica abaixo de 65535) e nunca é igual ao gravado. A largura fica porque a resposta ecoa o campo no mesmo tamanho.
fn other_endpoint(recorded: &[u8]) -> Vec<u8> {
    let colon = recorded
        .iter()
        .rposition(|byte| *byte == b':')
        .expect("an endpoint has a port");
    let rotate = |byte: u8| b'0' + (byte - b'0' + 3) % 10;
    let mut endpoint = recorded.to_vec();
    endpoint[colon - 1] = rotate(endpoint[colon - 1]);
    for byte in &mut endpoint[colon + 2..] {
        *byte = rotate(*byte);
    }
    assert_ne!(endpoint, recorded, "the new endpoint differs from the recorded one");
    endpoint
}

/// O pedido gravado com um id de transação novo (outro prefixo, outro contador em base 62, mesma largura) colado ao
/// endereço do servidor, e com um endereço:porta de cliente novo: a gravação tem uma sessão só, e mesmo assim o
/// endereço do cliente não pode entrar no casamento.
fn renewed(request: &[u8], serial: usize) -> Vec<u8> {
    let mut parts: Vec<Vec<u8>> = request.split(|byte| *byte == 0).map(<[u8]>::to_vec).collect();
    let id = [b"7799", &[BASE62[serial / 62 % 62], BASE62[serial % 62]][..]].concat();
    parts[0] = [&[0x01][..], &id, &parts[0][1 + ID_CHARS..]].concat();
    parts[1] = other_endpoint(&parts[1]);
    parts.join(&0)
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

/// Mata o simulador ao sair do teste, mesmo que uma asserção falhe.
struct Simulator(Child);

impl Drop for Simulator {
    fn drop(&mut self) {
        // O processo pode já ter terminado sozinho; o erro de `kill` nesse caso não importa.
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn infer_spec(name: &str) -> PathBuf {
    let spec = workdir(name).join("spec.json");
    camazotz(&["infer", text(&recording()), "-o", text(&spec)]);
    spec
}

fn simulator_command(spec: &Path, address: &str) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_camazotz"));
    command
        .args(["simulate", "--spec", text(spec), "--recording", text(&recording())])
        .args(["--role", "client", "--connect", address]);
    command
}

#[test]
fn simulator_dials_stays_quiet_then_answers_the_handshake_and_every_resource() {
    let dir = workdir("simulate");
    let spec = infer_spec("simulate");
    let log = dir.join("sim.jsonl");
    // Resumo de uma execução anterior não pode valer para esta.
    let _ = std::fs::remove_file(&log);
    let listener = TcpListener::bind("127.0.0.1:0").expect("listen on a free port");
    let address = listener.local_addr().expect("local address").to_string();
    let child = simulator_command(&spec, &address)
        .args(["--log", text(&log)])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("start the simulator");
    let _simulator = Simulator(child);
    let (mut stream, _) = listener.accept().expect("the simulator dials the server");

    // O dispositivo que disca não fala antes do primeiro pedido.
    stream.set_read_timeout(Some(QUIET)).expect("read timeout");
    let mut probe = [0u8; 1];
    let quiet = stream.read(&mut probe);
    assert!(
        matches!(&quiet, Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)),
        "the simulator sent something before the first request: {quiet:?}"
    );
    stream.set_read_timeout(Some(WAIT)).expect("read timeout");

    // Um pedido novo de cada recurso, o handshake primeiro (é a primeira mensagem da gravação).
    let recorded = messages(0);
    assert_eq!(
        path_of(&recorded[0]),
        "/Session/Hello",
        "the recording opens with the handshake"
    );
    // O recurso com parâmetros aparece nas duas formas na gravação (tokens vazios logo depois do handshake, cheios
    // depois); cada forma é pedida uma vez.
    let mut seen = BTreeSet::new();
    let mut forms = BTreeSet::new();
    for (serial, request) in recorded.iter().enumerate() {
        let empty_form = path_of(request) == PARAMS_PATH && token(request, 5).is_empty();
        if !forms.insert((path_of(request), empty_form)) {
            continue;
        }
        seen.insert(path_of(request));
        let sent = renewed(request, serial);
        stream.write_all(&sent).expect("send the request");
        let response = read_message(&mut stream);
        let before = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after the epoch");

        let name = path_of(request);
        // Pedido: id+endereço; resposta: id+serial, endereço, papel, caminho.
        assert_eq!(
            token(&response, 0)[1..=ID_CHARS],
            id_of(&sent),
            "{name}: the id is echoed"
        );
        assert_eq!(
            token(&response, 1),
            endpoint_of(&sent),
            "{name}: the client endpoint is echoed"
        );
        assert_eq!(token(&response, 2), "RSP", "{name}: it is a response");
        assert_eq!(
            token(&response, 3),
            name,
            "{name}: the response is of the asked resource"
        );
        let body = token_from_end(&response, 2);
        assert_eq!(
            token_from_end(&response, 3),
            format!("{:05}", body.len()),
            "{name}: the length matches the body"
        );
        let (day, month, year) = civil_from_days(i64::try_from(before.as_secs() / 86_400).expect("small day count"));
        assert_eq!(
            token_from_end(&response, 1),
            format!("{day:02}/{month:02}/{year:04}"),
            "{name}: the date is today (UTC)"
        );
        let clock: Vec<u64> = token_from_end(&response, 0)
            .split(':')
            .map(|part| part.parse().expect("digits"))
            .collect();
        let at = clock[0] * 3600 + clock[1] * 60 + clock[2];
        let now = before.as_secs() % 86_400;
        let distance = at.abs_diff(now).min(86_400 - at.abs_diff(now));
        assert!(distance <= 30, "{name}: the time {at} is not the current time {now}");
    }
    assert!(
        forms.contains(&(PARAMS_PATH.to_string(), true)) && forms.contains(&(PARAMS_PATH.to_string(), false)),
        "the parameter resource was asked in its empty and in its full form"
    );
    assert_eq!(
        seen.len(),
        RESOURCES + HANDSHAKE,
        "every resource and the handshake were asked once"
    );

    // Fechar a conexão encerra a sessão e o simulador escreve o resumo no log.
    drop(stream);
    let deadline = std::time::Instant::now() + WAIT;
    let summary = loop {
        let lines = std::fs::read_to_string(&log).unwrap_or_default();
        if let Some(line) = lines.lines().find(|line| line.contains("\"summary\"")) {
            break line.to_string();
        }
        assert!(
            std::time::Instant::now() < deadline,
            "no session summary in the log: {lines}"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(summary.contains("unknown_requests=0"), "{summary}");
    assert!(summary.contains("sent_unprompted=0"), "{summary}");
}

/// O pedido com o endereço:porta do cliente com um dígito a menos na porta (ou a mais, com `grow`): a resposta ecoa o
/// campo e tem de acompanhar a largura nova, com o tamanho refeito.
fn endpoint_of_other_width(request: &[u8], grow: bool) -> Vec<u8> {
    let mut parts: Vec<Vec<u8>> = request.split(|byte| *byte == 0).map(<[u8]>::to_vec).collect();
    if grow {
        parts[1].push(b'7');
    } else {
        parts[1].pop();
    }
    parts.join(&0)
}

#[test]
fn simulator_echoes_a_client_endpoint_of_another_width_and_keeps_the_size_exact() {
    let dir = workdir("echo-width");
    let spec = infer_spec("echo-width");
    let listener = TcpListener::bind("127.0.0.1:0").expect("listen on a free port");
    let address = listener.local_addr().expect("local address").to_string();
    let child = simulator_command(&spec, &address)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("start the simulator");
    let _simulator = Simulator(child);
    let (mut stream, _) = listener.accept().expect("the simulator dials the server");
    stream.set_read_timeout(Some(WAIT)).expect("read timeout");
    drop(dir);

    let recorded = messages(0);
    // O handshake abre a sessão, na largura gravada.
    stream.write_all(&renewed(&recorded[0], 0)).expect("send the handshake");
    read_message(&mut stream);
    let mut asked = BTreeSet::new();
    for (serial, request) in recorded.iter().enumerate().skip(1) {
        if path_of(request) == PARAMS_PATH || !asked.insert(path_of(request)) || asked.len() > 3 {
            continue;
        }
        for grow in [false, true] {
            let sent = endpoint_of_other_width(&renewed(request, serial), grow);
            stream.write_all(&sent).expect("send the request");
            let response = read_message(&mut stream);
            let name = path_of(request);
            assert_eq!(
                token(&response, 1),
                endpoint_of(&sent),
                "{name}: the endpoint is echoed with its new width"
            );
            assert_eq!(
                token(&response, 3),
                name,
                "{name}: the response is of the asked resource"
            );
            let body = token_from_end(&response, 2);
            assert_eq!(
                token_from_end(&response, 3),
                format!("{:05}", body.len()),
                "{name}: the length matches the body"
            );
        }
    }
    assert!(asked.len() >= 3, "several resources were asked: {asked:?}");
}

/// Endereço de loopback livre: abre a porta 0 e a solta para o `diff` abrir em seguida.
fn free_address() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("listen on a free port");
    listener.local_addr().expect("local address").to_string()
}

#[test]
fn diff_listen_between_two_simulators_of_the_recording_is_fully_equivalent() {
    let spec = infer_spec("diff-listen");
    let (address_a, address_b) = (free_address(), free_address());
    let mut diff = Command::new(env!("CARGO_BIN_EXE_camazotz"))
        .args(["diff", "--spec", text(&spec), "--requests", text(&recording())])
        .args(["--role", "client", "--allow-active"])
        .args(["--listen-a", &address_a, "--listen-b", &address_b, "--json"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start the diff");
    // O diff avisa em stderr que abriu as portas; só então os simuladores discam.
    let mut announcement = String::new();
    let stderr = diff.stderr.as_mut().expect("piped stderr");
    std::io::BufRead::read_line(&mut std::io::BufReader::new(stderr), &mut announcement)
        .expect("read the announcement");
    assert!(
        announcement.starts_with("waiting for device A"),
        "unexpected: {announcement}"
    );
    let _simulators = [&address_a, &address_b].map(|address| {
        Simulator(
            simulator_command(&spec, address)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("start the simulator"),
        )
    });
    let output = diff.wait_with_output().expect("wait for the diff");
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout).expect("JSON report");
    assert_eq!(
        report["total"].as_u64(),
        Some(90),
        "one comparison per recorded request: {report}"
    );
    assert_eq!(report["equivalent_percent"].as_f64(), Some(100.0), "{report}");
}
