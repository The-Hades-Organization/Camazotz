//! Detecção de corpo cifrado por critério que depende do tamanho da amostra: mensagens curtas de texto cifrado por XOR
//! autokey passam por cifradas; texto e binário claros do corpus, não.

use std::path::PathBuf;

use camazotz_capture::{Capture, DeviceRole, Direction, Options};
use camazotz_infer::{
    DEFAULT_MAX_FLOW_BYTES, Flow, POOLED_MIN_BYTES, analyze, expected_uniform_entropy, find_high_entropy,
};

const INITIAL_KEY: &[u8] = b"demo-key";

/// Gerador xorshift: valores reproduzíveis, sem dependência.
fn next(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state >> 24
}

/// XOR autokey: o fluxo de chave é a chave inicial seguida do texto claro.
fn autokey(plain: &[u8]) -> Vec<u8> {
    let stream: Vec<u8> = INITIAL_KEY.iter().chain(plain).copied().collect();
    plain.iter().zip(&stream).map(|(byte, key)| byte ^ key).collect()
}

/// Mensagens JSON curtas (abaixo da janela de 256 bytes) com um identificador hexadecimal sorteado em cada uma.
fn short_json_messages(count: usize) -> Vec<Vec<u8>> {
    let mut state = 11u64;
    (0..count)
        .map(|index| {
            let text = format!(
                "{{\"cmd\":\"read_item\",\"seq\":{index},\"nonce\":\"{:012x}\",\"digest\":\"{:016x}\"}}",
                next(&mut state) & 0xffff_ffff_ffff,
                next(&mut state)
            );
            text.into_bytes()
        })
        .collect()
}

fn stream_of(messages: &[Vec<u8>]) -> (Vec<u8>, Vec<std::ops::Range<usize>>) {
    let mut data = Vec::new();
    let mut units = Vec::new();
    for message in messages {
        let start = data.len();
        data.extend_from_slice(message);
        units.push(start..data.len());
    }
    (data, units)
}

#[test]
fn given_short_messages_of_autokey_cipher_when_scanning_then_every_message_is_flagged() {
    let messages: Vec<Vec<u8>> = short_json_messages(40).iter().map(|plain| autokey(plain)).collect();
    let (data, units) = stream_of(&messages);
    assert!(units.iter().all(|unit| unit.len() < 256));
    let spans = find_high_entropy(&data, &units);
    assert_eq!(spans.len(), units.len());
}

#[test]
fn given_the_same_short_messages_in_clear_when_scanning_then_nothing_is_flagged() {
    let (data, units) = stream_of(&short_json_messages(40));
    assert!(find_high_entropy(&data, &units).is_empty());
}

#[test]
fn given_too_few_short_cipher_bytes_when_scanning_then_nothing_is_flagged() {
    let messages: Vec<Vec<u8>> = short_json_messages(3).iter().map(|plain| autokey(plain)).collect();
    let (data, units) = stream_of(&messages);
    assert!(data.len() < POOLED_MIN_BYTES);
    assert!(find_high_entropy(&data, &units).is_empty());
}

#[test]
fn given_a_sample_size_when_asking_the_expected_entropy_then_it_grows_towards_eight_bits() {
    assert_eq!(expected_uniform_entropy(0), 0.0);
    assert!((expected_uniform_entropy(128) - 6.55).abs() < 0.05);
    assert!((expected_uniform_entropy(1024) - 7.81).abs() < 0.05);
    assert!(expected_uniform_entropy(1 << 20) > 7.99);
}

fn flows_of(name: &str) -> Vec<Flow> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../corpus")
        .join(name)
        .join("capture.pcap");
    let capture = Capture::open(path).expect("abrir a captura do corpus");
    let messages = capture
        .messages(Options::new(DeviceRole::Server))
        .expect("iniciar a leitura");
    Flow::collect(messages, DEFAULT_MAX_FLOW_BYTES).expect("ler as mensagens")
}

#[test]
fn given_the_xorlen_corpus_when_analysing_then_every_flow_reports_an_encrypted_body() {
    let analyses = analyze(&flows_of("xorlen"));
    assert_eq!(analyses.len(), 4, "two sessions, one flow per direction");
    for analysis in &analyses {
        assert!(!analysis.high_entropy.is_empty(), "{:?}", analysis.warnings);
        assert!(
            analysis
                .warnings
                .iter()
                .any(|warning| warning.contains("encrypted or compressed"))
        );
    }
    assert!(
        analyses
            .iter()
            .any(|analysis| analysis.direction == Direction::ToDevice)
    );
}

#[test]
fn given_the_clear_corpus_captures_when_analysing_then_no_flow_is_flagged() {
    for name in ["modbus", "mqtt", "dns", "textrpc", "textrpc-keyed", "crcframe"] {
        for analysis in analyze(&flows_of(name)) {
            assert!(analysis.high_entropy.is_empty(), "{name}: {:?}", analysis.warnings);
        }
    }
}
