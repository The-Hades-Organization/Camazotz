//! `emit fuzz` sobre os corpora sintéticos: um expansor de teste (semente fixa) deriva a gramática, aplica os fixups na
//! ordem escrita, codifica em Latin-1 e o resultado tem de ser explicado pela especificação (casa com um tipo do mesmo
//! sentido e respeita as regras dos campos). As sessões têm de ser aceitas pela máquina de estados.

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

use camazotz_sim::{CapturedMessage, UnexplainedReason, measure_coverage};
use camazotz_spec::{ChecksumRule, Direction, Endianness, Spec, encode_value};
use serde_json::Value;

const SEED: u64 = 0x5eed_cafe_f00d_0001;
const MESSAGES: usize = 1000;
const SESSIONS: usize = 100;
const OPEN: char = '\u{e000}';
const CLOSE: char = '\u{e001}';
/// Limite de recursão do expansor: a gramática é finita, o teto só evita travar se alguém a quebrar.
const EXPANSION_LIMIT: usize = 100_000;

fn corpus_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus")
}

fn workdir(name: &str) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let unique = format!("{}-{}-{name}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("emit-fuzz").join(unique);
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

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Infere a especificação do corpus; `textrpc` só tem o lado do cliente nomeado, por isso `--role client`.
fn infer(protocol: &str, dir: &Path) -> PathBuf {
    let spec = dir.join("spec.json");
    let capture = corpus_dir().join(protocol).join("capture.pcap");
    let mut args = vec!["infer", text(&capture), "-o", text(&spec)];
    if protocol == "textrpc" {
        args.extend(["--role", "client"]);
    }
    let output = camazotz(&args);
    assert!(output.status.success(), "{}", stderr(&output));
    spec
}

fn emit_fuzz(spec: &Path, out: &Path, extra: &[&str]) -> Output {
    let mut args = vec!["emit", "fuzz", "--spec", text(spec), "-o", text(out)];
    args.extend_from_slice(extra);
    camazotz(&args)
}

fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(path).expect("read the file")).expect("the file is JSON")
}

/// Gerador de números pseudoaleatórios determinístico (xorshift64*).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }
}

struct Fuzz {
    grammar: Value,
    fixups: HashMap<String, Vec<Value>>,
    spec: Spec,
    direction: Direction,
}

impl Fuzz {
    fn load(protocol: &str, direction: Direction) -> Self {
        let dir = workdir(protocol);
        let spec_path = infer(protocol, &dir);
        let out = dir.join("fuzz");
        let direction_name = match direction {
            Direction::ClientToDevice => "client_to_device",
            Direction::DeviceToClient => "device_to_client",
        };
        let output = emit_fuzz(&spec_path, &out, &["--direction", direction_name]);
        assert!(output.status.success(), "{}", stderr(&output));
        let fixups = read_json(&out.join("fixups.json"))
            .as_array()
            .expect("fixups is a list")
            .iter()
            .map(|entry| {
                (
                    entry["message"].as_str().expect("message").to_owned(),
                    entry["fixups"].as_array().expect("fixups").clone(),
                )
            })
            .collect();
        let spec = Spec::from_json(&std::fs::read_to_string(&spec_path).expect("read the spec")).expect("parse spec");
        Self {
            grammar: read_json(&out.join("grammar.json")),
            fixups,
            spec,
            direction,
        }
    }

    /// Deriva `symbol` escolhendo uma alternativa por sorteio.
    fn expand(&self, symbol: &str, rng: &mut Rng, out: &mut String, budget: &mut usize) {
        assert!(*budget > 0, "the grammar does not terminate");
        *budget -= 1;
        if !(symbol.starts_with('<') && symbol.ends_with('>')) {
            out.push_str(symbol);
            return;
        }
        let alternatives = self.grammar[symbol]
            .as_array()
            .unwrap_or_else(|| panic!("nonterminal {symbol} is not defined"));
        let alternative = alternatives[rng.below(alternatives.len())]
            .as_array()
            .expect("alternative");
        for part in alternative {
            self.expand(part.as_str().expect("symbol"), rng, out, budget);
        }
    }

    fn message_symbols(&self) -> Vec<String> {
        self.grammar["<message>"]
            .as_array()
            .expect("<message> alternatives")
            .iter()
            .map(|alternative| alternative[0].as_str().expect("symbol").to_owned())
            .collect()
    }

    /// Uma mensagem do símbolo dado, com os fixups aplicados.
    fn message(&self, symbol: &str, rng: &mut Rng, counter: &mut u64) -> Vec<u8> {
        let mut raw = String::new();
        self.expand(symbol, rng, &mut raw, &mut EXPANSION_LIMIT.clone());
        let mut bytes = self.apply_tlv(&raw, symbol);
        for fixup in self.fixups.get(symbol).map(Vec::as_slice).unwrap_or_default() {
            if fixup["rule"]["kind"] != "tlv" {
                apply_fixup(fixup, &mut bytes, counter);
            }
        }
        bytes
    }

    /// Troca os marcadores de cada bloco pelo comprimento do valor, os internos primeiro.
    fn apply_tlv(&self, raw: &str, symbol: &str) -> Vec<u8> {
        let rule = self
            .fixups
            .get(symbol)
            .and_then(|list| list.iter().find(|fixup| fixup["rule"]["kind"] == "tlv"))
            .map(|fixup| fixup["rule"].clone());
        let mut out: Vec<u8> = Vec::new();
        let mut opened: Vec<usize> = Vec::new();
        for ch in raw.chars() {
            match ch {
                OPEN => opened.push(out.len()),
                CLOSE => {
                    let start = opened.pop().expect("a close marker has its open marker");
                    let length = encode_length(out.len() - start, &rule.as_ref().expect("a tlv fixup")["length"]);
                    out.splice(start..start, length);
                }
                other => out.push(u8::try_from(u32::from(other)).expect("terminals are Latin-1")),
            }
        }
        assert!(opened.is_empty(), "every open marker is closed");
        out
    }
}

fn encode_length(length: usize, form: &Value) -> Vec<u8> {
    match form["form"].as_str().expect("length form") {
        "short_long" if length < 0x80 => vec![length as u8],
        "short_long" => {
            let significant: Vec<u8> = (length as u32)
                .to_be_bytes()
                .into_iter()
                .skip_while(|b| *b == 0)
                .collect();
            let mut out = vec![0x80 | significant.len() as u8];
            out.extend(significant);
            out
        }
        "fixed" => {
            let width = form["width"].as_u64().expect("width") as usize;
            let endianness = if form["endianness"] == "little" {
                Endianness::Little
            } else {
                Endianness::Big
            };
            encode_value(length as u64, width, endianness)
        }
        other => panic!("unknown length form {other}"),
    }
}

fn endianness(value: &Value) -> Endianness {
    if value == "little" {
        Endianness::Little
    } else {
        Endianness::Big
    }
}

fn write_value(bytes: &mut [u8], offset: usize, width: usize, order: Endianness, value: u64, decimal: bool) {
    let encoded = if decimal {
        format!("{value:0width$}").into_bytes()
    } else {
        encode_value(value, width, order)
    };
    let tail = &encoded[encoded.len() - width..];
    bytes[offset..offset + width].copy_from_slice(tail);
}

/// Um fixup que não é de bloco: contagem, tamanho, contador ou checksum.
fn apply_fixup(fixup: &Value, bytes: &mut Vec<u8>, counter: &mut u64) {
    let offset = fixup["offset"].as_u64().expect("offset") as usize;
    let width = fixup["width"].as_u64().expect("width") as usize;
    let order = endianness(&fixup["endianness"]);
    let decimal = fixup["format"] == "ascii_decimal";
    let rule = &fixup["rule"];
    if bytes.len() < offset + width {
        return;
    }
    match rule["kind"].as_str().expect("rule kind") {
        "count" => {
            let start = rule["record_offset"].as_u64().expect("record_offset") as usize;
            let size = rule["record_width"].as_u64().expect("record_width") as usize;
            let count = bytes.len().saturating_sub(start) / size;
            write_value(bytes, offset, width, order, count as u64, decimal);
        }
        "size" => {
            let measured = match rule["span"].as_str().expect("span") {
                "whole_message" => bytes.len(),
                "after_field" => bytes.len() - (offset + width),
                "next_field" => fixup["measures"]["width"].as_u64().expect("measures.width") as usize,
                other => panic!("unknown size span {other}"),
            };
            let scale = rule["scale"].as_u64().expect("scale").max(1);
            let delta = rule["delta"].as_i64().expect("delta");
            let value = (measured as i64 - delta).max(0) as u64 / scale;
            write_value(bytes, offset, width, order, value, decimal);
        }
        "counter" => {
            *counter += 1;
            write_value(bytes, offset, width, order, *counter, decimal);
        }
        "checksum" => {
            let checksum: ChecksumRule = serde_json::from_value(rule.clone()).expect("checksum rule");
            let expected = checksum
                .expected(bytes, width, offset)
                .expect("the message holds the checksum");
            bytes[offset..offset + width].copy_from_slice(&expected);
        }
        other => panic!("unknown fixup rule {other}"),
    }
}

fn captured(fuzz: &Fuzz, bytes: Vec<u8>) -> CapturedMessage {
    CapturedMessage {
        direction: fuzz.direction,
        bytes,
    }
}

/// `count` mensagens, cada uma com o símbolo `<message>` de que veio.
fn generate(fuzz: &Fuzz, count: usize) -> Vec<(String, Vec<u8>)> {
    let symbols = fuzz.message_symbols();
    let mut rng = Rng(SEED);
    let mut counter = 0u64;
    (0..count)
        .map(|_| {
            let symbol = symbols[rng.below(symbols.len())].clone();
            let bytes = fuzz.message(&symbol, &mut rng, &mut counter);
            (symbol, bytes)
        })
        .collect()
}

fn assert_all_explained(protocol: &str) {
    let fuzz = Fuzz::load(protocol, Direction::ClientToDevice);
    let messages: Vec<CapturedMessage> = generate(&fuzz, MESSAGES)
        .into_iter()
        .map(|(_, bytes)| captured(&fuzz, bytes))
        .collect();
    let report = measure_coverage(&fuzz.spec, &messages);
    assert_eq!(report.total, MESSAGES);
    let unmatched: Vec<String> = report
        .unexplained
        .iter()
        .filter(|message| matches!(message.reason, UnexplainedReason::NoMatchingType))
        .take(3)
        .map(|message| format!("{message:?}"))
        .collect();
    assert!(
        unmatched.is_empty(),
        "{protocol}: generated messages matched to no type, e.g. {unmatched:?}"
    );
}

#[test]
fn given_the_modbus_spec_when_expanding_message_then_every_result_is_matched_to_a_type() {
    assert_all_explained("modbus");
}

#[test]
fn given_the_crcframe_spec_when_expanding_message_then_every_result_is_matched_to_a_type() {
    assert_all_explained("crcframe");
}

#[test]
fn given_the_textrpc_spec_when_expanding_message_then_every_result_is_matched_to_a_type() {
    assert_all_explained("textrpc");
}

#[test]
fn given_the_nesttlv_spec_when_expanding_message_then_every_result_is_matched_to_a_type() {
    assert_all_explained("nesttlv");
}

#[test]
fn given_the_mixseg_spec_when_expanding_message_then_every_result_is_matched_to_a_type() {
    assert_all_explained("mixseg");
}

/// Resolve o tipo que a especificação atribui a uma mensagem gerada.
fn type_of(fuzz: &Fuzz, bytes: Vec<u8>) -> String {
    let report = measure_coverage(&fuzz.spec, &[captured(fuzz, bytes)]);
    if let Some(explained) = report.by_type.first() {
        return explained.message_type.clone();
    }
    match report.unexplained.first().map(|message| &message.reason) {
        Some(UnexplainedReason::FieldsOutsideRules { message_type, .. }) => message_type.clone(),
        other => panic!("the generated message is matched to no type: {other:?}"),
    }
}

/// A sequência de tipos é aceita pela máquina: as transições do outro sentido não aparecem na gramática (passo em
/// silêncio), então o autômato é percorrido como um NFA com epsilon nelas.
fn accepted(fuzz: &Fuzz, sequence: &[String]) -> bool {
    let machine = fuzz.spec.states.as_ref().expect("the spec has a state machine");
    let silent = |state: &str| -> BTreeSet<String> {
        let mut reached = BTreeSet::from([state.to_owned()]);
        let mut pending = vec![state.to_owned()];
        while let Some(current) = pending.pop() {
            for transition in machine
                .transitions
                .iter()
                .filter(|t| t.from == current && t.direction != fuzz.direction)
            {
                if reached.insert(transition.to.clone()) {
                    pending.push(transition.to.clone());
                }
            }
        }
        reached
    };
    let mut current = silent(&machine.initial);
    for message_type in sequence {
        let mut next = BTreeSet::new();
        for state in &current {
            for transition in machine
                .transitions
                .iter()
                .filter(|t| &t.from == state && &t.message_type == message_type)
            {
                next.extend(silent(&transition.to));
            }
        }
        if next.is_empty() {
            return false;
        }
        current = next;
    }
    true
}

#[test]
fn given_the_textrpc_spec_when_expanding_session_then_every_sequence_is_accepted_by_the_state_machine() {
    let fuzz = Fuzz::load("textrpc", Direction::ClientToDevice);
    let mut rng = Rng(SEED);
    let message_symbols: BTreeSet<String> = fuzz.message_symbols().into_iter().collect();
    let mut longest = 0;
    for _ in 0..SESSIONS {
        let mut steps = Vec::new();
        collect_messages(&fuzz, "<session>", &message_symbols, &mut rng, &mut steps);
        longest = longest.max(steps.len());
        let mut counter = 0u64;
        let types: Vec<String> = steps
            .iter()
            .map(|symbol| type_of(&fuzz, fuzz.message(symbol, &mut rng, &mut counter)))
            .collect();
        assert!(types.len() <= 32, "a session has at most 32 messages");
        assert!(accepted(&fuzz, &types), "the state machine rejects {types:?}");
    }
    assert!(longest > 0, "at least one session has a message");
}

/// Deriva `<session>` e guarda, em ordem, os símbolos de mensagem que ela usa.
fn collect_messages(fuzz: &Fuzz, symbol: &str, messages: &BTreeSet<String>, rng: &mut Rng, out: &mut Vec<String>) {
    if messages.contains(symbol) {
        out.push(symbol.to_owned());
        return;
    }
    let alternatives = fuzz.grammar[symbol].as_array().expect("session nonterminal");
    let alternative = alternatives[rng.below(alternatives.len())]
        .as_array()
        .expect("alternative");
    for part in alternative {
        collect_messages(fuzz, part.as_str().expect("symbol"), messages, rng, out);
    }
}

/// Lê um comprimento `short_long`; devolve o valor e quantos bytes ele ocupou.
fn read_short_long(bytes: &[u8]) -> Option<(usize, usize)> {
    let first = *bytes.first()?;
    if first < 0x80 {
        return Some((usize::from(first), 1));
    }
    let count = usize::from(first & 0x7f);
    let digits = bytes.get(1..=count)?;
    Some((
        digits.iter().fold(0usize, |acc, byte| (acc << 8) | usize::from(*byte)),
        1 + count,
    ))
}

#[test]
fn given_nesttlv_when_a_value_is_longer_than_127_then_its_length_is_in_the_long_form() {
    let fuzz = Fuzz::load("nesttlv", Direction::ClientToDevice);
    let offset = fuzz
        .fixups
        .values()
        .flatten()
        .find(|f| f["rule"]["kind"] == "tlv")
        .expect("a tlv fixup")["offset"]
        .as_u64()
        .expect("offset") as usize;
    let mut long_form = 0;
    let with_blocks: BTreeSet<&String> = fuzz
        .fixups
        .iter()
        .filter(|(_, list)| list.iter().any(|f| f["rule"]["kind"] == "tlv"))
        .map(|(symbol, _)| symbol)
        .collect();
    for (symbol, bytes) in generate(&fuzz, MESSAGES) {
        if !with_blocks.contains(&symbol) {
            continue;
        }
        // Bloco de nível mais alto: tag de 1 byte, comprimento, valor; tem de consumir a mensagem inteira.
        let (length, used) = read_short_long(&bytes[offset + 1..]).expect("the top block has a length");
        assert_eq!(
            offset + 1 + used + length,
            bytes.len(),
            "the top block spans the message: {bytes:02x?}"
        );
        if length >= 0x80 {
            assert!(
                bytes[offset + 1] & 0x80 != 0 && used > 1,
                "{length} bytes need the long form"
            );
            long_form += 1;
        }
    }
    assert!(long_form > 0, "no generated message has a value longer than 127 bytes");
}

#[test]
fn given_nesttlv_when_limiting_the_depth_then_the_grammar_stops_at_that_depth() {
    let dir = workdir("depth");
    let spec = infer("nesttlv", &dir);
    let shallow = dir.join("shallow");
    let deep = dir.join("deep");
    assert!(emit_fuzz(&spec, &shallow, &["--max-depth", "1"]).status.success());
    assert!(emit_fuzz(&spec, &deep, &["--max-depth", "16"]).status.success());
    let size = |path: &Path| std::fs::metadata(path.join("grammar.json")).expect("grammar").len();
    assert!(
        size(&shallow) < size(&deep),
        "a lower --max-depth gives a smaller grammar"
    );
}

#[test]
fn given_a_max_depth_outside_the_range_when_emitting_then_it_exits_2() {
    let dir = workdir("range");
    let spec = infer("modbus", &dir);
    for value in ["0", "65"] {
        let output = emit_fuzz(&spec, &dir.join("out"), &["--max-depth", value]);
        assert_eq!(
            output.status.code(),
            Some(2),
            "--max-depth {value}: {}",
            stderr(&output)
        );
    }
}

#[test]
fn given_a_spec_without_messages_when_emitting_then_it_exits_1() {
    let dir = workdir("empty");
    let spec_path = infer("modbus", &dir);
    let mut spec = read_json(&spec_path);
    spec["messages"] = Value::Array(Vec::new());
    // Tudo o que aponta para um tipo de mensagem (estados, seletores, tempos...) sai junto, senão a especificação deixa
    // de carregar; fica só o que descreve o protocolo.
    let object = spec.as_object_mut().expect("spec is an object");
    object.retain(|key, value| {
        matches!(key.as_str(), "protocol" | "messages") || !(value.is_array() || value.is_object())
    });
    let empty = dir.join("empty.json");
    std::fs::write(&empty, serde_json::to_vec(&spec).expect("serialize")).expect("write the spec");
    let output = emit_fuzz(&empty, &dir.join("out"), &[]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("specification has no message type"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn given_an_existing_output_dir_when_emitting_then_files_of_the_user_are_left_alone() {
    let dir = workdir("overwrite");
    let spec = infer("modbus", &dir);
    let out = dir.join("out");
    std::fs::create_dir_all(&out).expect("create the output directory");
    std::fs::write(out.join("notes.txt"), "mine").expect("write the user file");
    std::fs::write(out.join("grammar.json"), "stale").expect("write a stale grammar");
    assert!(emit_fuzz(&spec, &out, &[]).status.success());
    assert_eq!(std::fs::read_to_string(out.join("notes.txt")).expect("read"), "mine");
    assert_ne!(
        std::fs::read_to_string(out.join("grammar.json")).expect("read"),
        "stale"
    );
}

/// Especificação de `crcframe` em que um campo constante de 4 bytes do tipo `to_device.op_0x01` guarda um valor
/// fictício e único (`QZXJ`); `sensitive` marca (ou não) esse campo.
fn spec_with_serial(dir: &Path, masked: bool) -> PathBuf {
    let mut spec = read_json(&infer("crcframe", dir));
    let kind = spec["messages"]
        .as_array_mut()
        .expect("messages")
        .iter_mut()
        .find(|kind| kind["id"] == "to_device.op_0x01")
        .expect("the opcode 0x01 type");
    let field = kind["fields"]
        .as_array_mut()
        .expect("fields")
        .iter_mut()
        .find(|field| field["name"] == "field_02")
        .expect("the constant field");
    field["value"] = Value::from("515a584a");
    if masked {
        spec["sensitive"] = serde_json::json!([
            { "message": "to_device.op_0x01", "field": "field_02", "kind": "serial" }
        ]);
    }
    let path = dir.join(if masked { "masked.json" } else { "plain.json" });
    std::fs::write(&path, serde_json::to_vec(&spec).expect("serialize")).expect("write the spec");
    path
}

#[test]
fn given_a_masked_serial_when_emitting_then_no_recorded_value_appears_in_the_output() {
    let dir = workdir("masked");
    let control = dir.join("control");
    assert!(
        emit_fuzz(&spec_with_serial(&dir, false), &control, &[])
            .status
            .success()
    );
    let literal = std::fs::read_to_string(control.join("grammar.json")).expect("read the grammar");
    assert!(
        literal.contains("QZXJ"),
        "without the mark the constant is a literal (control)"
    );

    let out = dir.join("out");
    let output = emit_fuzz(&spec_with_serial(&dir, true), &out, &[]);
    assert!(output.status.success(), "{}", stderr(&output));
    for name in ["grammar.json", "fixups.json", "README.md"] {
        let content = std::fs::read_to_string(out.join(name)).expect("read the output");
        assert!(!content.contains("QZXJ"), "{name} carries the recorded value");
    }
}
