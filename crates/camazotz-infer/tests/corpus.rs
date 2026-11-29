//! Etapa de mensagens contra o corpus público: o gabarito (`truth.json`) diz onde cada mensagem começa e termina.

use std::path::PathBuf;

use camazotz_capture::{Capture, DeviceRole, Direction, Options};
use camazotz_infer::{
    ContentKind, DEFAULT_MAX_FLOW_BYTES, Endianness, Flow, FlowAnalysis, Framing, LengthCounts, LengthEncoding,
    LengthPrefix, analyze,
};
use serde_json::Value;

fn corpus_dir(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../corpus")
        .join(name)
}

fn flows_of(name: &str) -> Vec<Flow> {
    let capture = Capture::open(corpus_dir(name).join("capture.pcap")).expect("abrir a captura do corpus");
    let messages = capture
        .messages(Options::new(DeviceRole::Server))
        .expect("iniciar a leitura");
    Flow::collect(messages, DEFAULT_MAX_FLOW_BYTES).expect("ler as mensagens")
}

/// Tamanhos das mensagens do gabarito, por (conexão, sentido), na ordem em que aparecem.
fn truth_lengths(name: &str) -> Vec<((u64, bool), Vec<usize>)> {
    let text = std::fs::read_to_string(corpus_dir(name).join("truth.json")).expect("ler o gabarito");
    let truth: Value = serde_json::from_str(&text).expect("o gabarito é JSON");
    let mut groups: Vec<((u64, bool), Vec<usize>)> = Vec::new();
    for message in truth["messages"].as_array().expect("lista de mensagens") {
        let stream = message["stream"].as_u64().expect("stream");
        let from_device = message["direction"] == "server_to_client";
        let length = message["payload_length"].as_u64().expect("payload_length") as usize;
        match groups.iter_mut().find(|(key, _)| *key == (stream, from_device)) {
            Some((_, lengths)) => lengths.push(length),
            None => groups.push(((stream, from_device), vec![length])),
        }
    }
    groups.sort_by_key(|(key, _)| *key);
    groups
}

fn found_lengths(flows: &[Flow], analyses: &[FlowAnalysis]) -> Vec<((u64, bool), Vec<usize>)> {
    let mut found: Vec<((u64, bool), Vec<usize>)> = flows
        .iter()
        .zip(analyses)
        .map(|(flow, analysis)| {
            let key = (flow.session.0, flow.direction == Direction::FromDevice);
            (key, analysis.messages.iter().map(|range| range.len()).collect())
        })
        .collect();
    found.sort_by_key(|(key, _)| *key);
    found
}

fn assert_same_lengths(name: &str) {
    let flows = flows_of(name);
    let analyses = analyze(&flows);
    let truth = truth_lengths(name);
    let found = found_lengths(&flows, &analyses);
    assert_eq!(found.len(), truth.len(), "número de fluxos direcionais");
    for ((_, expected), (_, actual)) in truth.iter().zip(&found) {
        assert_eq!(actual, expected);
    }
}

#[test]
fn given_the_modbus_capture_when_analysing_then_a_length_field_covering_the_mbap_length_is_found() {
    let flows = flows_of("modbus");
    for analysis in analyze(&flows) {
        // O campo de tamanho do MBAP está nos bytes 4 e 5. Os dois bytes anteriores (identificador de protocolo) são
        // sempre zero, então ler um campo de 4 bytes desde o byte 2 dá as mesmas fronteiras: ambos valem.
        let Framing::LengthPrefix(prefix) = analysis.framing.framing else {
            panic!("esperava prefixo de tamanho: {:?}", analysis.framing);
        };
        let LengthEncoding::Fixed { width, endianness } = prefix.encoding else {
            panic!("esperava campo de largura fixa: {prefix:?}");
        };
        assert_eq!(endianness, Endianness::Big);
        assert_eq!(prefix.counts, LengthCounts::BytesAfterField);
        assert!(
            prefix.offset <= 4 && prefix.offset + usize::from(width) >= 6,
            "{prefix:?}"
        );
        assert!(analysis.framing.confidence > 0.8, "{:?}", analysis.framing);
        assert!(!analysis.framing.evidence.is_empty());
    }
}

#[test]
fn given_the_modbus_capture_when_analysing_then_every_message_boundary_matches_the_truth() {
    assert_same_lengths("modbus");
}

#[test]
fn given_the_mqtt_capture_when_analysing_then_the_varint_length_at_offset_1_is_found_in_both_directions() {
    let flows = flows_of("mqtt");
    let expected = Framing::LengthPrefix(LengthPrefix {
        offset: 1,
        encoding: LengthEncoding::Varint,
        counts: LengthCounts::BytesAfterField,
    });
    for analysis in analyze(&flows) {
        assert_eq!(analysis.framing.framing, expected);
    }
}

#[test]
fn given_the_mqtt_capture_when_analysing_then_every_message_boundary_matches_the_truth() {
    assert_same_lengths("mqtt");
}

#[test]
fn given_the_dns_capture_when_analysing_then_each_datagram_is_one_message_with_full_confidence() {
    let flows = flows_of("dns");
    let analyses = analyze(&flows);
    for analysis in &analyses {
        assert_eq!(analysis.framing.framing, Framing::Datagram);
        assert_eq!(analysis.framing.confidence, 1.0);
    }
    assert_same_lengths("dns");
}

#[test]
fn given_the_corpus_captures_when_classifying_then_they_are_binary_without_entropy_warnings() {
    for name in ["modbus", "mqtt", "dns"] {
        let flows = flows_of(name);
        for analysis in analyze(&flows) {
            assert_eq!(analysis.content.kind, ContentKind::Binary, "{name}");
            assert!(analysis.high_entropy.is_empty(), "{name}: {:?}", analysis.warnings);
            assert!(analysis.remainder.is_empty(), "{name}");
        }
    }
}
