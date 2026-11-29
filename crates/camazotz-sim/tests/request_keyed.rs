//! Métrica `request_keyed` sobre uma conversa sintética: pedidos de dois tipos reapresentados em ordem embaralhada.

mod diff_support;

use camazotz_sim::{Baseline, MeasureOptions, RecordedMessage, Recording, measure_simulator};
use camazotz_spec::Direction;
use diff_support::*;

fn message(direction: Direction, bytes: Vec<u8>) -> RecordedMessage {
    RecordedMessage { direction, bytes }
}

/// Pares pedido/resposta na ordem dada; `answer` escolhe a resposta gravada de cada pedido.
fn recording(ops: &[u8], answer: impl Fn(usize, u8) -> Vec<u8>) -> Recording {
    let messages = ops
        .iter()
        .enumerate()
        .flat_map(|(index, op)| {
            [
                message(Direction::ClientToDevice, request(*op)),
                message(Direction::DeviceToClient, answer(index, *op)),
            ]
        })
        .collect();
    Recording::new(messages).expect("valid recording")
}

/// O contador fica fixo: o que a métrica mede aqui é o corpo de cada tipo, não o contador da sessão.
fn correct_answer(_index: usize, op: u8) -> Vec<u8> {
    match op {
        OP_STATUS => status_response(0, 1, 0xAA),
        _ => ack_response(0),
    }
}

/// A especificação sintética com o contador tratado como campo comum.
fn plain_spec() -> camazotz_spec::Spec {
    let mut spec = spec();
    for message in &mut spec.messages {
        for field in message.fields.iter_mut().filter(|field| field.name == "seq") {
            field.semantics = camazotz_spec::SemanticClass::Unknown;
        }
    }
    spec
}

const OPS: [u8; 8] = [
    OP_STATUS, OP_ACK, OP_STATUS, OP_STATUS, OP_ACK, OP_ACK, OP_STATUS, OP_ACK,
];

#[test]
fn given_every_recorded_answer_is_right_when_measuring_then_request_keyed_is_total() {
    let report = measure_simulator(
        plain_spec(),
        &recording(&OPS, correct_answer),
        MeasureOptions::default(),
    )
    .expect("fidelity runs");
    let keyed = report.request_keyed.expect("the metric is measured");
    assert_eq!(keyed.total.applicable, OPS.len());
    assert_eq!(keyed.total.percent, Some(100.0));
    assert_eq!(keyed.by_type.len(), 2);
    assert!(keyed.by_type.iter().all(|entry| entry.score.percent == Some(100.0)));
}

#[test]
fn given_the_same_shuffle_seed_when_measuring_twice_then_the_metric_repeats() {
    let options = MeasureOptions {
        shuffle_seed: 7,
        ..MeasureOptions::default()
    };
    let conversation = recording(&OPS, correct_answer);
    let first = measure_simulator(plain_spec(), &conversation, options).expect("fidelity runs");
    let second = measure_simulator(plain_spec(), &conversation, options).expect("fidelity runs");
    assert_eq!(first.request_keyed, second.request_keyed);
    assert_eq!(first.request_keyed.expect("measured").seed, 7);
}

#[test]
fn given_a_baseline_without_the_metric_when_comparing_then_it_is_new_and_not_a_regression() {
    let conversation = recording(&OPS, correct_answer);
    let report = measure_simulator(plain_spec(), &conversation, MeasureOptions::default()).expect("fidelity runs");
    let mut old = serde_json::to_value(&report).expect("serializes");
    old.as_object_mut().expect("object").remove("request_keyed");
    let baseline = Baseline::from_json(&old.to_string()).expect("old reports still load");
    let comparison = report.compared_to(&baseline).comparison.expect("compared");
    assert_eq!(comparison.regressions, 0);
    assert!(!comparison.request_keyed.is_empty());
}

#[test]
fn given_a_higher_request_keyed_in_the_baseline_when_comparing_then_it_is_a_regression() {
    let report = measure_simulator(
        plain_spec(),
        &recording(&OPS, correct_answer),
        MeasureOptions::default(),
    )
    .expect("fidelity runs");
    let mut inflated = serde_json::to_value(&report).expect("serializes");
    inflated["request_keyed"]["total"]["percent"] = serde_json::Value::from(101.0);
    let baseline = Baseline::from_json(&inflated.to_string()).expect("loads");
    let comparison = report.compared_to(&baseline).comparison.expect("compared");
    assert!(comparison.regressions >= 1);
}
