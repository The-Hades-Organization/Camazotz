//! Dissector Lua sobre especificações sintéticas: o arquivo gerado é válido, é determinístico e, rodado numa API
//! mínima do Wireshark (`support/mock_wireshark.lua`), remonta o fluxo e monta a árvore esperada.
//!
//! Os testes que precisam do interpretador `lua` ou do `luac` se dispensam quando ele não está instalado.

use std::path::{Path, PathBuf};
use std::process::Command;

use camazotz_emit::{
    DissectorAnchor, DissectorError, DissectorFraming, DissectorLength, DissectorOptions, render_dissector,
};
use camazotz_spec::{
    BodySchema, Confidence, DeviceRole, Direction, Endianness, Field, JsonClass, JsonField, JsonType, MessageBody,
    MessageRole, MessageType, Opcode, Protocol, SemanticClass, Spec, StringEncoding, Transport, TypeKey,
};

fn field(name: &str, offset: usize, width: usize, semantics: SemanticClass) -> Field {
    Field {
        name: name.to_owned(),
        offset,
        width,
        endianness: Endianness::Big,
        semantics,
        confidence: Confidence::new(1.0).expect("valid"),
        evidence: vec![],
        rule: None,
        delimiter: None,
        width_from: None,
    }
}

fn message(id: &str, direction: Direction, fields: Vec<Field>) -> MessageType {
    MessageType {
        id: id.to_owned(),
        opcode: None,
        type_key: None,
        direction,
        role: if direction == Direction::ClientToDevice {
            MessageRole::Request
        } else {
            MessageRole::Response
        },
        responds_to: None,
        responds_to_also: Vec::new(),
        answered_opcodes: Vec::new(),
        fidelity: None,
        segmentation: None,
        initiative: None,
        fields,
    }
}

fn protocol(transport: Transport, port: Option<u16>) -> Protocol {
    Protocol {
        name: "target-01".to_owned(),
        transport,
        device_role: DeviceRole::Server,
        port,
        decryption: None,
    }
}

/// Binário: `[op:1][len:2 LE][value:2 LE]`, o campo de tamanho conta o que vem depois dele.
fn binary_spec() -> Spec {
    let mut spec = Spec::new(protocol(Transport::Tcp, Some(7000)));
    let mut read = message(
        "read",
        Direction::ClientToDevice,
        vec![
            field("op", 0, 1, SemanticClass::Constant { value: vec![1] }),
            field("len", 1, 2, SemanticClass::Size),
            field("value", 3, 2, SemanticClass::Counter),
        ],
    );
    read.fields[1].endianness = Endianness::Little;
    read.fields[2].endianness = Endianness::Little;
    read.opcode = Some(Opcode {
        offset: 0,
        width: 1,
        endianness: Endianness::Big,
        mask: None,
        value: 1,
    });
    spec.messages.push(read);
    spec
}

fn binary_framing() -> DissectorOptions {
    DissectorOptions {
        to_device: Some(DissectorFraming::LengthPrefix {
            offset: 1,
            length: DissectorLength::Fixed {
                width: 2,
                endianness: Endianness::Little,
            },
            counts_whole: false,
        }),
        ..DissectorOptions::default()
    }
}

/// Texto: `<tipo>\0<corpo JSON>\x04`, tamanho em 3 dígitos logo depois do primeiro `\0`.
fn text_spec() -> Spec {
    let mut spec = Spec::new(protocol(Transport::Tcp, Some(7001)));
    let mut get = message(
        "get-status",
        Direction::ClientToDevice,
        vec![
            field(
                "path",
                0,
                7,
                SemanticClass::String {
                    encoding: StringEncoding::Ascii,
                },
            ),
            field("length", 8, 3, SemanticClass::Size),
            field("body", 11, 2, SemanticClass::Unknown),
        ],
    );
    get.fields[0].delimiter = Some(0);
    get.fields[2].delimiter = Some(4);
    get.type_key = Some(TypeKey {
        index: 0,
        separator: 0,
        value: "/status".to_owned(),
    });
    spec.messages.push(get);
    spec.bodies.push(MessageBody {
        message: "get-status".to_owned(),
        field: 2,
        schema: BodySchema::Json {
            fields: vec![JsonField {
                path: "$.ok".to_owned(),
                json_type: JsonType::Bool,
                optional: false,
                range: None,
                length: None,
                semantics: JsonClass::Unknown,
                confidence: Confidence::new(1.0).expect("valid"),
                evidence: vec![],
            }],
        },
    });
    spec
}

fn text_framing() -> DissectorOptions {
    DissectorOptions {
        to_device: Some(DissectorFraming::AsciiLength {
            anchor: DissectorAnchor::AfterSeparator { byte: 0, count: 1 },
            digits: 3,
            trailer: 1,
        }),
        ..DissectorOptions::default()
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn scratch(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("dissector-lua");
    std::fs::create_dir_all(&dir).expect("create the scratch directory");
    dir.join(name)
}

fn have(program: &str) -> bool {
    Command::new(program).arg("-v").output().is_ok()
}

/// Roda o dissector no `lua` com a API de mentira; `None` quando não há `lua`.
fn run_lua(name: &str, source: &str, ports: (u16, u16), segments: &[String]) -> Option<String> {
    if !have("lua") {
        eprintln!("`lua` is not installed: skipping");
        return None;
    }
    let path = scratch(name);
    std::fs::write(&path, source).expect("write the dissector");
    let harness = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/support/mock_wireshark.lua");
    let output = Command::new("lua")
        .arg(harness)
        .arg(&path)
        .arg(ports.0.to_string())
        .arg(ports.1.to_string())
        .args(segments)
        .output()
        .expect("run lua");
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    Some(String::from_utf8(output.stdout).expect("UTF-8 output"))
}

#[test]
fn the_dissector_is_deterministic() {
    let spec = binary_spec();
    let first = render_dissector(&spec, &binary_framing()).expect("renders");
    let second = render_dissector(&spec, &binary_framing()).expect("renders");
    assert_eq!(first, second);
}

#[test]
fn the_file_says_it_was_generated() {
    let lua = render_dissector(&binary_spec(), &binary_framing()).expect("renders");
    assert!(lua.starts_with("-- Generated by Camazotz"), "{}", &lua[..80]);
}

#[test]
fn a_specification_without_port_needs_one_unless_the_heuristic_is_asked() {
    let spec = Spec::new(protocol(Transport::Tcp, None));
    assert_eq!(
        render_dissector(&spec, &DissectorOptions::default()),
        Err(DissectorError::NoPort)
    );
    let heuristic = DissectorOptions {
        heuristic: true,
        ..DissectorOptions::default()
    };
    let lua = render_dissector(&spec, &heuristic).expect("renders");
    assert!(lua.contains("proto:register_heuristic(\"tcp\", heuristic)"));
}

#[test]
fn the_ports_option_replaces_the_specification_port() {
    let options = DissectorOptions {
        ports: vec![9002, 9001, 9002],
        ..binary_framing()
    };
    let lua = render_dissector(&binary_spec(), &options).expect("renders");
    assert!(lua.contains("local PORTS = { 9001, 9002 }"));
    assert!(!lua.contains("7000"));
}

#[test]
fn the_name_option_is_escaped_in_the_generated_text() {
    let options = DissectorOptions {
        name: Some("odd \"name\"\\".to_owned()),
        ..binary_framing()
    };
    let lua = render_dissector(&binary_spec(), &options).expect("renders");
    assert!(lua.contains(r#"local NAME = "odd \"name\"\\""#));
    assert!(lua.contains("Proto(\"odd_name\""));
}

#[test]
fn the_generated_lua_parses() {
    if !have("luac") {
        eprintln!("`luac` is not installed: skipping");
        return;
    }
    for (name, spec, options) in [
        ("binary.lua", binary_spec(), binary_framing()),
        ("text.lua", text_spec(), text_framing()),
        (
            "udp.lua",
            Spec::new(protocol(Transport::Udp, Some(53))),
            DissectorOptions {
                heuristic: true,
                ..DissectorOptions::default()
            },
        ),
    ] {
        let path = scratch(name);
        std::fs::write(&path, render_dissector(&spec, &options).expect("renders")).expect("write");
        let output = Command::new("luac").arg("-p").arg(&path).output().expect("run luac");
        assert!(
            output.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn binary_messages_split_over_segments_are_reassembled_and_shown_field_by_field() {
    let lua = render_dissector(&binary_spec(), &binary_framing()).expect("renders");
    // Mensagem: op=1, len=2 (LE), value=0x0102 (LE) → 5 bytes; chega em dois segmentos e a segunda vem colada à terceira.
    let message = [1u8, 2, 0, 0x02, 0x01];
    let segments = vec![hex(&message[..2]), format!("{}{}", hex(&message[2..]), hex(&message))];
    let Some(out) = run_lua("binary_run.lua", &lua, (40000, 7000), &segments) else {
        return;
    };
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(
        lines.iter().filter(|line| **line == "ADD message target-01").count(),
        2,
        "{out}"
    );
    assert!(out.contains("  ADD Message type=read\n"), "{out}");
    assert!(out.contains("  ADD Direction=client to device\n"), "{out}");
    assert!(out.contains("  ADD value [counter]=258\n"), "{out}");
    assert!(out.contains("PENDING 0"), "{out}");
    assert!(out.contains("PORT tcp.port:7000"), "{out}");
}

#[test]
fn a_message_cut_short_stays_pending_instead_of_being_shown() {
    let lua = render_dissector(&binary_spec(), &binary_framing()).expect("renders");
    let Some(out) = run_lua("binary_cut.lua", &lua, (40000, 7000), &[hex(&[1, 2, 0, 0x02])]) else {
        return;
    };
    assert!(out.contains("PENDING 4"), "{out}");
    assert!(!out.contains("ADD message"), "{out}");
}

#[test]
fn an_unknown_opcode_is_shown_as_unknown_data() {
    let lua = render_dissector(&binary_spec(), &binary_framing()).expect("renders");
    let Some(out) = run_lua(
        "binary_unknown.lua",
        &lua,
        (40000, 7000),
        &[hex(&[9, 2, 0, 0xaa, 0xbb])],
    ) else {
        return;
    };
    assert!(out.contains("ADD Message type=unknown"), "{out}");
    assert!(out.contains("ADD Data=09"), "{out}");
}

#[test]
fn text_messages_use_the_type_key_the_delimiters_and_the_json_body() {
    let lua = render_dissector(&text_spec(), &text_framing()).expect("renders");
    // `/status\0` + 3 dígitos (11 bytes de corpo) + corpo + `\x04` de fim, que o enquadramento conta como trailer.
    let wire = b"/status\x00011{\"ok\":true}\x04";
    assert_eq!(wire.len(), 8 + 3 + 11 + 1);
    let segments = vec![hex(&wire[..9]), hex(&wire[9..])];
    let Some(out) = run_lua("text_run.lua", &lua, (40000, 7001), &segments) else {
        return;
    };
    assert!(out.contains("  ADD Message type=get-status\n"), "{out}");
    assert!(out.contains("ADD path [string]=/status"), "{out}");
    assert!(out.contains("[unknown, json]="), "{out}");
    assert!(out.contains("PENDING 0"), "{out}");
}

#[test]
fn udp_datagrams_are_one_message_each() {
    let mut spec = Spec::new(protocol(Transport::Udp, Some(5300)));
    let mut query = message(
        "query",
        Direction::ClientToDevice,
        vec![
            field("id", 0, 2, SemanticClass::Counter),
            field("flags", 2, 2, SemanticClass::Unknown),
        ],
    );
    query.opcode = Some(Opcode {
        offset: 2,
        width: 2,
        endianness: Endianness::Big,
        mask: Some(0x8000),
        value: 0,
    });
    spec.messages.push(query);
    let lua = render_dissector(&spec, &DissectorOptions::default()).expect("renders");
    let Some(out) = run_lua(
        "udp_run.lua",
        &lua,
        (40000, 5300),
        &[hex(&[0, 7, 0x01, 0x00]), hex(&[0, 8, 0x81, 0x80])],
    ) else {
        return;
    };
    assert!(out.contains("ADD id [counter]=7"), "{out}");
    // O segundo datagrama tem o bit alto ligado: não casa com a máscara, e fica como desconhecido.
    assert!(out.contains("ADD Message type=unknown"), "{out}");
}
