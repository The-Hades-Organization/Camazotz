//! `diff` entre dois servidores sintéticos em loopback e comparação de respostas já coletadas.

mod diff_support;

use camazotz_sim::{DiffConfig, DiffError, DivergenceKind, Reply, compare_replies, run_diff};
use camazotz_spec::{DeviceRole, Transport};
use diff_support::*;

fn requests() -> Vec<Vec<u8>> {
    vec![request(OP_STATUS), request(OP_ACK), request(OP_STATUS), request(OP_ACK)]
}

async fn diff_against(behavior: Behavior) -> camazotz_sim::DiffReport {
    let config = DiffConfig {
        reference: spawn_tcp_server(Behavior::default()).await,
        candidate: spawn_tcp_server(behavior).await,
        options: tcp_options(),
    };
    run_diff(&spec(), &requests(), &config).await.expect("diff runs")
}

#[tokio::test]
async fn identical_servers_are_fully_equivalent() {
    let report = diff_against(Behavior::default()).await;
    assert_eq!(report.total, 4);
    assert_eq!(report.equivalent, 4);
    assert_eq!(report.equivalent_percent, Some(100.0));
    assert!(report.divergences.is_empty());
    assert!(report.by_field.is_empty());
}

#[tokio::test]
async fn wrong_enumeration_value_diverges_on_that_field_only() {
    let report = diff_against(Behavior {
        mode: 0,
        ..Behavior::default()
    })
    .await;
    assert_eq!(report.equivalent_percent, Some(50.0));
    assert_eq!(report.by_field.len(), 1);
    assert_eq!(report.by_field[0].field, "mode");
    assert_eq!(report.by_field[0].count, 2);
    assert_eq!(report.divergences[0].kind, DivergenceKind::Value);
    assert_eq!(report.divergences[0].exchange, 0);
    assert_eq!(report.divergences[0].reference.as_deref(), Some("01"));
    assert_eq!(report.divergences[0].candidate.as_deref(), Some("00"));
}

#[tokio::test]
async fn counter_that_does_not_advance_breaks_the_rule() {
    let report = diff_against(Behavior {
        frozen_counter: true,
        ..Behavior::default()
    })
    .await;
    assert_eq!(report.equivalent_percent, Some(50.0));
    assert!(
        report
            .divergences
            .iter()
            .all(|d| d.field == "seq" && d.kind == DivergenceKind::Rule)
    );
    let exchanges: Vec<usize> = report.divergences.iter().map(|d| d.exchange).collect();
    assert_eq!(exchanges, vec![2, 3]);
}

#[tokio::test]
async fn size_field_is_checked_by_rule_not_by_equality() {
    let report = diff_against(Behavior {
        bad_ack_size: true,
        ..Behavior::default()
    })
    .await;
    assert_eq!(report.equivalent_percent, Some(50.0));
    assert!(
        report
            .divergences
            .iter()
            .all(|d| d.field == "length" && d.kind == DivergenceKind::Rule)
    );
}

#[tokio::test]
async fn unknown_field_is_compared_by_equality_with_a_warning() {
    let report = diff_against(Behavior {
        tag: 0x55,
        ..Behavior::default()
    })
    .await;
    assert_eq!(report.by_field.len(), 1);
    assert_eq!(report.by_field[0].field, "tag");
    assert!(report.warnings.iter().any(|w| w.field == "tag"));
}

#[tokio::test]
async fn candidate_that_hangs_up_is_a_missing_response() {
    let report = diff_against(Behavior {
        close_after: Some(1),
        ..Behavior::default()
    })
    .await;
    assert_eq!(report.equivalent, 1);
    let missing: Vec<usize> = report
        .divergences
        .iter()
        .filter(|d| d.kind == DivergenceKind::Missing)
        .map(|d| d.exchange)
        .collect();
    assert_eq!(missing, vec![1, 2, 3]);
}

#[tokio::test]
async fn udp_targets_are_compared_by_datagram() {
    let config = DiffConfig {
        reference: spawn_udp_server(Behavior::default()).await,
        candidate: spawn_udp_server(Behavior {
            mode: 0,
            ..Behavior::default()
        })
        .await,
        options: udp_options(),
    };
    let spec = spec_with(Transport::Udp, DeviceRole::Server);
    let report = run_diff(&spec, &requests(), &config).await.expect("diff runs");
    assert_eq!(report.equivalent_percent, Some(50.0));
}

#[tokio::test]
async fn device_that_dials_out_is_refused() {
    let config = DiffConfig {
        reference: spawn_tcp_server(Behavior::default()).await,
        candidate: spawn_tcp_server(Behavior::default()).await,
        options: tcp_options(),
    };
    let spec = spec_with(Transport::Tcp, DeviceRole::Client);
    let error = run_diff(&spec, &requests(), &config)
        .await
        .expect_err("client role is not supported");
    assert!(matches!(error, DiffError::UnsupportedDeviceRole));
}

#[tokio::test]
async fn unreachable_candidate_is_a_connect_error() {
    let mut candidate = spawn_tcp_server(Behavior::default()).await;
    // Porta reservada para o teste: o servidor acima ocupa a dele, esta ninguém escuta.
    candidate.address.set_port(1);
    let config = DiffConfig {
        reference: spawn_tcp_server(Behavior::default()).await,
        candidate,
        options: tcp_options(),
    };
    let error = run_diff(&spec(), &requests(), &config)
        .await
        .expect_err("nobody listens");
    assert!(matches!(error, DiffError::Candidate(_)));
}

#[test]
fn different_types_are_a_type_divergence() {
    let reference = [Reply::Message(status_response(0, 1, 0xAA))];
    let candidate = [Reply::Message(ack_response(0))];
    let report = compare_replies(&spec(), &reference, &candidate);
    assert_eq!(report.divergences.len(), 1);
    assert_eq!(report.divergences[0].kind, DivergenceKind::Type);
}

#[test]
fn counter_with_the_same_value_on_both_sides_is_equivalent_even_when_frozen() {
    let frozen = [
        Reply::Message(status_response(7, 1, 0xAA)),
        Reply::Message(status_response(7, 1, 0xAA)),
    ];
    let report = compare_replies(&spec(), &frozen, &frozen);
    assert_eq!(report.equivalent, 2);
}

#[test]
fn counter_with_the_same_step_from_a_different_start_is_equivalent() {
    let reference = [
        Reply::Message(status_response(1, 1, 0xAA)),
        Reply::Message(status_response(2, 1, 0xAA)),
    ];
    let candidate = [
        Reply::Message(status_response(10, 1, 0xAA)),
        Reply::Message(status_response(11, 1, 0xAA)),
    ];
    let report = compare_replies(&spec(), &reference, &candidate);
    assert_eq!(report.equivalent, 2);
}

#[test]
fn counter_with_a_different_step_is_a_rule_divergence() {
    let reference = [
        Reply::Message(status_response(1, 1, 0xAA)),
        Reply::Message(status_response(2, 1, 0xAA)),
    ];
    let candidate = [
        Reply::Message(status_response(1, 1, 0xAA)),
        Reply::Message(status_response(5, 1, 0xAA)),
    ];
    let report = compare_replies(&spec(), &reference, &candidate);
    assert_eq!(report.divergences.len(), 1);
    assert_eq!(report.divergences[0].field, "seq");
    assert_eq!(report.divergences[0].kind, DivergenceKind::Rule);
}

#[test]
fn both_sides_silent_count_as_equivalent() {
    let report = compare_replies(&spec(), &[Reply::Silent], &[Reply::Silent]);
    assert_eq!(report.equivalent, 1);
}

#[test]
fn responses_no_type_explains_are_compared_byte_for_byte_with_a_warning() {
    let report = compare_replies(
        &spec(),
        &[Reply::Message(vec![7, 7, 7])],
        &[Reply::Message(vec![7, 7, 8])],
    );
    assert_eq!(report.equivalent, 0);
    assert_eq!(report.divergences[0].field, "<message>");
    assert_eq!(report.warnings.len(), 1);
}

#[test]
fn empty_sequence_has_no_percentage() {
    let report = compare_replies(&spec(), &[], &[]);
    assert_eq!(report.total, 0);
    assert_eq!(report.equivalent_percent, None);
}

#[test]
fn report_serializes_to_json() {
    let reference = [Reply::Message(status_response(0, 1, 0xAA))];
    let candidate = [Reply::Message(status_response(0, 0, 0xAA))];
    let json = compare_replies(&spec(), &reference, &candidate)
        .to_json()
        .expect("json");
    let value: serde_json::Value = serde_json::from_str(&json).expect("valid json");
    assert_eq!(value["equivalent_percent"], 0.0);
    assert_eq!(value["divergences"][0]["field"], "mode");
    assert_eq!(value["divergences"][0]["kind"], "value");
}
