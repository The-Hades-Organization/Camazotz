//! Tabela "o que cada saída expressa" de `emit kaitai`, `emit nom` e `emit fuzz`: uma linha por teste, sobre uma
//! especificação escrita à mão, com a construção listada em cada saída.

use camazotz_emit::{
    FUZZ_DEFAULT_MAX_DEPTH, FuzzOptions, KaitaiOptions, NomOptions, generate_fuzz, generate_kaitai, generate_nom,
};
use camazotz_spec::{Direction, Spec};
use serde_json::{Value, json};

/// Produção de `to_device_a` na gramática: opcode literal, 9 bytes (3 numéricos, 1 largura estranha), o enum, e 5 bytes
/// de tamanho, contador e soma.
const PRODUCTION_A: &str = r#""<to_device_a>": [["\u0001", "<byte>", "<byte>", "<byte>", "<byte>", "<byte>", "<byte>", "<byte>", "<byte>", "<byte>", "<to_device_a_mode>", "<byte>", "<byte>", "<byte>", "<byte>", "<byte>"]]"#;

fn field(name: &str, offset: usize, width: usize, class: Value, extra: Value) -> Value {
    let mut field = json!({
        "name": name, "offset": offset, "width": width, "endianness": "big",
        "confidence": 0.9, "evidence": [0],
    });
    let object = field.as_object_mut().expect("field is an object");
    for (key, value) in class.as_object().expect("class is an object") {
        object.insert(key.clone(), value.clone());
    }
    for (key, value) in extra.as_object().expect("extra is an object") {
        object.insert(key.clone(), value.clone());
    }
    field
}

fn constant(name: &str, offset: usize, hex: &str) -> Value {
    field(
        name,
        offset,
        hex.len() / 2,
        json!({"class": "constant", "value": hex}),
        json!({}),
    )
}

fn spec(messages: Vec<Value>, sensitive: Value) -> Spec {
    let document = json!({
        "schema_version": 1,
        "protocol": {"device_role": "server", "name": "hand", "port": 7000, "transport": "tcp"},
        "messages": messages,
        "sensitive": sensitive,
    });
    Spec::from_json(&document.to_string()).expect("the hand-made specification loads")
}

/// Tipo com opcode e campos binários de cada família (numérico, largura estranha, enum, tamanho, contador, soma).
fn binary_spec() -> Spec {
    let size = json!({"kind": "size", "span": "after_field", "scale": 1, "delta": 0});
    let counter = json!({"kind": "counter", "shared_across_types": false});
    let checksum = json!({
        "kind": "checksum", "algorithm": {"type": "xor"}, "start": 0, "position": "end", "endianness": "big"
    });
    let unknown = json!({"class": "unknown"});
    spec(
        vec![json!({
            "id": "to_device.a", "direction": "client_to_device", "role": "request",
            "opcode": {"offset": 0, "width": 1, "endianness": "big", "value": 1},
            "fields": [
                constant("op", 0, "01"),
                field("num16", 1, 2, unknown.clone(), json!({})),
                field("num32", 3, 4, unknown.clone(), json!({"endianness": "little"})),
                field("odd", 7, 3, unknown, json!({})),
                field("mode", 10, 1, json!({"class": "enumeration", "values": [1, 2, 3]}), json!({})),
                field("len", 11, 2, json!({"class": "size"}), json!({"rule": size})),
                field("count", 13, 2, json!({"class": "counter"}), json!({"rule": counter})),
                field("sum", 15, 1, json!({"class": "checksum"}), json!({"rule": checksum})),
            ],
        })],
        json!([]),
    )
}

/// Tipos com chave textual e sem nenhuma chave, com campos delimitados, texto, variantes e um campo sensível.
fn text_spec() -> Spec {
    let ascii = json!({"class": "string", "encoding": "ascii"});
    spec(
        vec![
            json!({
                "id": "to_device.text", "direction": "client_to_device", "role": "request",
                "type_key": {"index": 1, "separator": 0, "value": "GET"},
                "fields": [
                    constant("head", 0, "6864"),
                    constant("sep0", 2, "00"),
                    constant("verb", 3, "474554"),
                    constant("sep1", 6, "00"),
                    field("label", 7, 5, ascii, json!({"delimiter": 0})),
                    constant("sep2", 12, "00"),
                    field(
                        "switch", 13, 3,
                        json!({"class": "variants", "values": ["6f6e00", "6f6666"]}),
                        json!({"delimiter": 0})
                    ),
                ],
            }),
            json!({
                "id": "to_device.plain", "direction": "client_to_device", "role": "request",
                "fields": [constant("mark", 0, "ff"), field("tail", 1, 2, json!({"class": "unknown"}), json!({}))],
            }),
        ],
        json!([{"message": "to_device.text", "field": "label", "kind": "serial"}]),
    )
}

fn kaitai(spec: &Spec) -> String {
    let emitted = generate_kaitai(spec, &KaitaiOptions::default()).expect("kaitai output");
    emitted.files.into_iter().next().expect("one .ksy file").contents
}

fn nom(spec: &Spec) -> String {
    let emitted = generate_nom(spec, &NomOptions::default()).expect("nom output");
    emitted
        .files
        .into_iter()
        .find(|file| file.path == "src/lib.rs")
        .expect("the crate has a lib.rs")
        .contents
}

/// `(grammar.json, fixups.json)`.
fn fuzz(spec: &Spec) -> (String, String) {
    let options = FuzzOptions {
        direction: Direction::ClientToDevice,
        max_depth: FUZZ_DEFAULT_MAX_DEPTH,
    };
    let emitted = generate_fuzz(spec, &options).expect("fuzz output");
    let read = |name: &str| {
        emitted
            .files
            .iter()
            .find(|file| file.path == name)
            .unwrap_or_else(|| panic!("{name} is generated"))
            .contents
            .clone()
    };
    (read("grammar.json"), read("fixups.json"))
}

fn assert_has(output: &str, needle: &str) {
    assert!(output.contains(needle), "missing `{needle}` in:\n{output}");
}

#[test]
fn given_a_type_with_an_opcode_when_emitting_then_each_output_dispatches_on_it() {
    let spec = binary_spec();
    let ksy = kaitai(&spec);
    assert_has(&ksy, "switch-on: selector");
    assert_has(&ksy, "1: to_device_a");
    let lib = nom(&spec);
    assert_has(&lib, "Message::ToDeviceA(");
    assert_has(&lib, "support::opcode(input, 0, 1, true, None)");
    assert_has(&fuzz(&spec).0, r#""<message>": [["<to_device_a>"]]"#);
}

#[test]
fn given_a_type_with_a_text_key_when_emitting_then_each_output_dispatches_on_the_token() {
    let spec = text_spec();
    let ksy = kaitai(&spec);
    assert_has(&ksy, "switch-on: probe.token");
    assert_has(&ksy, r#"'"GET"': to_device_text"#);
    let lib = nom(&spec);
    assert_has(&lib, "support::token(input, 1, 0)");
    assert_has(&lib, "try_to_device_text(input)");
    assert_has(&fuzz(&spec).0, r#"["<to_device_text>"]"#);
}

#[test]
fn given_a_type_with_neither_when_emitting_then_it_is_its_own_type_tried_after_the_dispatch() {
    let spec = text_spec();
    let ksy = kaitai(&spec);
    assert_has(&ksy, "to_device_plain:");
    assert_has(&ksy, "Has neither an opcode nor a type key");
    assert_has(&nom(&spec), ".or_else(|| try_to_device_plain(input))");
    assert_has(
        &fuzz(&spec).0,
        r#""<message>": [["<to_device_text>"], ["<to_device_plain>"]]"#,
    );
}

#[test]
fn given_fixed_numeric_fields_when_emitting_then_each_output_reads_them_with_their_width_and_endianness() {
    let spec = binary_spec();
    let ksy = kaitai(&spec);
    assert_has(&ksy, "type: u2be");
    assert_has(&ksy, "type: u4le");
    let lib = nom(&spec);
    assert_has(&lib, "nom::number::complete::be_u16");
    assert_has(&lib, "nom::number::complete::le_u32");
    assert_has(&fuzz(&spec).0, PRODUCTION_A);
}

#[test]
fn given_a_field_of_another_fixed_width_when_emitting_then_it_is_a_sized_read() {
    let spec = binary_spec();
    assert_has(&kaitai(&spec), "size: 3");
    assert_has(&nom(&spec), "nom::bytes::complete::take::<_, _, ParseErr<'_>>(3usize)");
    assert_has(&fuzz(&spec).0, PRODUCTION_A);
}

#[test]
fn given_a_delimiter_when_emitting_then_each_output_stops_at_it_without_consuming_it() {
    let spec = text_spec();
    let ksy = kaitai(&spec);
    assert_has(&ksy, "terminator: 0");
    assert_has(&ksy, "include: false");
    assert_has(&ksy, "consume: false");
    assert_has(
        &nom(&spec),
        "nom::bytes::complete::take_till::<_, _, ParseErr<'_>>(|byte: u8| byte == 0x00)",
    );
    // Bytes imprimíveis (o texto sem o delimitador) e depois o delimitador.
    assert_has(
        &fuzz(&spec).0,
        r#""<printable>", "<printable>", "<printable>", "<printable>", "<printable>", "\u0000""#,
    );
}

#[test]
fn given_a_constant_when_emitting_then_each_output_fixes_its_bytes() {
    let spec = text_spec();
    assert_has(&kaitai(&spec), "contents: [0x68, 0x64]");
    assert_has(&nom(&spec), "tag::<_, _, ParseErr<'_>>(&[0x68, 0x64][..])");
    assert_has(&fuzz(&spec).0, r#""<to_device_text>": [["hd", "#);
}

#[test]
fn given_an_enumeration_when_emitting_then_unknown_values_are_kept_not_rejected() {
    let spec = binary_spec();
    let ksy = kaitai(&spec);
    assert_has(&ksy, "enum: to_device_a_mode");
    assert_has(&ksy, "2: v_2");
    // O inteiro fica como está (valor desconhecido não é recusado); cada valor vira constante.
    let lib = nom(&spec);
    assert_has(&lib, "pub const TO_DEVICE_A_MODE_2: u8 = 2;");
    assert_has(
        &lib,
        "let (input, v_mode) = nom::number::complete::u8::<_, ParseErr<'_>>(input)?;",
    );
    // Um literal por valor, três vezes cada (peso 3), e um valor aleatório com peso 1 em 10.
    let grammar = fuzz(&spec).0;
    assert_has(
        &grammar,
        r#""<to_device_a_mode>": [["\u0001"], ["\u0001"], ["\u0001"], ["\u0002"], ["\u0002"], ["\u0002"], ["\u0003"], ["\u0003"], ["\u0003"], ["<byte>"]]"#,
    );
}

#[test]
fn given_variants_when_emitting_then_each_value_is_listed() {
    let spec = text_spec();
    assert_has(&kaitai(&spec), "one of 0x6f6e00, 0x6f6666");
    assert_has(
        &nom(&spec),
        "pub const TO_DEVICE_TEXT_SWITCH_VARIANT_1: &[u8] = &[0x6f, 0x66, 0x66];",
    );
    assert_has(&fuzz(&spec).0, r#""<to_device_text_switch>": [["on\u0000"], ["off"]]"#);
}

#[test]
fn given_a_string_when_emitting_then_each_output_reads_text_in_its_encoding() {
    let spec = text_spec();
    let ksy = kaitai(&spec);
    assert_has(&ksy, "type: str");
    assert_has(&ksy, "encoding: ASCII");
    assert_has(&nom(&spec), "support::utf8(bytes, input)?");
    assert_has(&fuzz(&spec).0, "<printable>");
}

#[test]
fn given_a_size_rule_when_emitting_then_the_measured_span_is_read_and_the_length_is_fixed_after_generation() {
    let spec = binary_spec();
    let ksy = kaitai(&spec);
    assert_has(&ksy, "size: len");
    assert_has(&ksy, "The bytes measured by `len`.");
    assert_has(&nom(&spec), "support::span(u64::from(v_len), 1, 0, 0, input)?");
    assert_has(
        &fuzz(&spec).1,
        r#"{"offset": 11, "width": 2, "endianness": "big", "rule": {"kind": "size""#,
    );
}

#[test]
fn given_a_counter_when_emitting_then_it_is_documented_and_fixed_after_generation() {
    let spec = binary_spec();
    assert_has(&kaitai(&spec), "doc: 'counter, step varies'");
    assert_has(&nom(&spec), "/// counter, step varies");
    assert_has(
        &fuzz(&spec).1,
        r#"{"offset": 13, "width": 2, "endianness": "big", "rule": {"kind": "counter""#,
    );
}

#[test]
fn given_a_checksum_when_emitting_then_it_is_documented_verifiable_and_fixed_last() {
    let spec = binary_spec();
    assert_has(
        &kaitai(&spec),
        "checksum xor8, over bytes from 0 up to this field, at the end of the message",
    );
    let lib = nom(&spec);
    assert_has(&lib, "pub fn verify_checksum(&self) -> bool");
    assert_has(&lib, "support::xor8(data)");
    let fixups = fuzz(&spec).1;
    let size = fixups.find(r#""kind": "size""#).expect("size fixup");
    let sum = fixups.find(r#""kind": "checksum""#).expect("checksum fixup");
    assert!(
        size < sum,
        "the checksum goes last, so it covers the fixed lengths:\n{fixups}"
    );
}

#[test]
fn given_a_sensitive_field_when_emitting_then_no_output_carries_a_recorded_value() {
    let spec = text_spec();
    assert_has(&kaitai(&spec), "doc: 'masked (serial)'");
    assert_has(&nom(&spec), "/// masked (serial)");
    // A gramática não tem valor gravado do campo: só bytes imprimíveis.
    assert_has(&fuzz(&spec).0, "<printable>");
}
