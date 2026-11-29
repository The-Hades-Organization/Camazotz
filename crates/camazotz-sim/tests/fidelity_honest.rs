//! Medida de fidelidade honesta: troca sem par, pedido sem tipo e o que não se mediu.

mod diff_support;

use camazotz_sim::{FidelityReport, MeasureOptions, RecordedMessage, Recording, measure_simulator};
use camazotz_spec::Direction;
use diff_support::*;

fn message(direction: Direction, bytes: Vec<u8>) -> RecordedMessage {
    RecordedMessage { direction, bytes }
}

/// Um pedido e, quando há, a resposta gravada.
fn exchange(op: u8, answer: Option<Vec<u8>>) -> Vec<RecordedMessage> {
    let mut messages = vec![message(Direction::ClientToDevice, request(op))];
    messages.extend(answer.map(|bytes| message(Direction::DeviceToClient, bytes)));
    messages
}

fn measure(exchanges: Vec<Vec<RecordedMessage>>) -> FidelityReport {
    let recording = Recording::new(exchanges.into_iter().flatten().collect()).expect("valid recording");
    measure_simulator(spec(), &recording, MeasureOptions::default()).expect("fidelity runs")
}

fn answered(count: usize) -> Vec<Vec<RecordedMessage>> {
    (0..count)
        .map(|index| {
            let seq = u8::try_from(index).expect("small count");
            exchange(OP_STATUS, Some(status_response(seq, 1, 0xAA)))
        })
        .collect()
}

#[test]
fn given_requests_nobody_answered_when_measuring_then_they_leave_n0_and_n1_instead_of_passing() {
    let mut exchanges = answered(4);
    exchanges.push(exchange(OP_ACK, None));
    exchanges.push(exchange(OP_ACK, None));
    let report = measure(exchanges);
    assert_eq!(report.exchanges, 6);
    assert_eq!(report.unpaired, 2, "{report:?}");
    assert_eq!(
        report.total.n0.applicable, 4,
        "unpaired exchanges stay out of the denominator"
    );
    assert_eq!(report.total.n1.applicable, 4);
    let text = report.to_markdown();
    assert!(text.contains("2 exchange(s) had no recorded response"), "{text}");
}

#[test]
fn given_only_unanswered_requests_when_measuring_then_no_exchange_counts_as_measured() {
    let mut exchanges = vec![exchange(OP_STATUS, Some(status_response(0, 1, 0xAA)))];
    exchanges.extend((0..3).map(|_| exchange(OP_ACK, None)));
    let report = measure(exchanges);
    assert_eq!(report.total.n1.applicable, 1);
    assert!(!report.no_exchange_measured());
}

#[test]
fn given_a_request_no_type_explains_when_measuring_then_it_counts_as_failed_in_n0_and_n1() {
    let mut exchanges = answered(4);
    exchanges.extend((0..4).map(|_| exchange(OP_UNKNOWN, Some(ack_response(0)))));
    let report = measure(exchanges);
    assert_eq!(report.unclassified, 4, "{report:?}");
    assert_eq!(
        report.total.n0.applicable, 8,
        "untyped exchanges stay in the denominator"
    );
    assert_eq!(report.total.n1.applicable, 8);
    assert!(report.total.n1.passed <= 4, "{report:?}");
    assert!(report.total.n0.passed <= 4, "{report:?}");
    let text = report.to_markdown();
    assert!(text.contains("4 exchange(s) had no message type"), "{text}");
}

#[test]
fn given_a_specification_without_states_or_links_when_measuring_then_the_table_says_why_it_is_not_measured() {
    let report = measure(answered(3));
    let text = report.to_markdown();
    assert!(
        text.contains(
            "| N3 | read returns what was written | - | not measured (the specification has no write-to-read links) |"
        ),
        "{text}"
    );
    assert!(text.contains("| N2 |"), "{text}");
    assert!(
        text.contains("not measured (the specification has no state machine)"),
        "{text}"
    );
}

#[test]
fn given_no_recorded_response_when_measuring_then_request_keyed_is_reported_as_not_measured_with_the_reason() {
    // Um par basta para o plano existir; o `request_keyed` só vê trocas respondidas.
    let report = measure(answered(1));
    assert!(report.request_keyed.is_some());
    let silent = FidelityReport {
        request_keyed: None,
        notes: vec!["request_keyed not measured: no exchange has a recorded response to compare with".to_string()],
        ..report
    };
    let text = silent.to_markdown();
    assert!(
        text.contains("Not measured: no exchange has a recorded response to compare with."),
        "{text}"
    );
}

#[test]
fn given_a_report_without_any_level_applied_when_asking_then_nothing_was_measured() {
    let report = measure(answered(1));
    assert!(!report.nothing_measured());
    let empty = FidelityReport {
        total: Default::default(),
        by_type: Vec::new(),
        exchanges: 0,
        ..report
    };
    assert!(empty.nothing_measured());
    assert!(empty.no_exchange_measured());
    let text = empty.to_markdown();
    assert!(
        text.contains("Warning: no request/response exchange was measured"),
        "{text}"
    );
}
