//! Fidelidade entre dois servidores sintéticos em loopback e pontuação de respostas já coletadas.

mod diff_support;

use camazotz_sim::{DiffConfig, DiffError, Level, Mode, Reply, run_fidelity_targets, score_peer_replies};
use camazotz_spec::{DeviceRole, Transport};
use diff_support::*;

fn requests() -> Vec<Vec<u8>> {
    vec![request(OP_STATUS), request(OP_ACK), request(OP_STATUS), request(OP_ACK)]
}

async fn measure(behavior: Behavior) -> camazotz_sim::FidelityReport {
    let config = DiffConfig {
        reference: spawn_tcp_server(Behavior::default()).await,
        candidate: spawn_tcp_server(behavior).await,
        options: tcp_options(),
    };
    run_fidelity_targets(&spec(), &requests(), &config)
        .await
        .expect("fidelity runs")
}

#[tokio::test]
async fn identical_servers_score_full_marks_on_n0_and_n1() {
    let report = measure(Behavior::default()).await;
    assert_eq!(report.mode, Mode::Targets);
    assert_eq!(report.exchanges, 4);
    assert_eq!(report.total.get(Level::N0).percent, Some(100.0));
    assert_eq!(report.total.get(Level::N1).percent, Some(100.0));
    assert!(report.divergences.is_empty());
}

#[tokio::test]
async fn a_wrong_field_keeps_n0_down_and_n1_down_for_that_type_only() {
    let report = measure(Behavior {
        mode: 0,
        ..Behavior::default()
    })
    .await;
    assert_eq!(report.total.get(Level::N0).percent, Some(50.0));
    assert_eq!(report.total.get(Level::N1).percent, Some(50.0));
    assert_eq!(report.by_type.len(), 2);
}

#[tokio::test]
async fn levels_that_need_the_plan_are_reported_as_not_measured() {
    let report = measure(Behavior::default()).await;
    assert_eq!(report.total.get(Level::N3).applicable, 0);
    assert_eq!(report.total.get(Level::N4).applicable, 0);
    assert!(report.notes.iter().any(|note| note.starts_with("N3 not measured")));
    assert!(report.notes.iter().any(|note| note.starts_with("N4 not measured")));
}

#[test]
fn silence_on_both_sides_counts_as_identical() {
    let requests = requests();
    let silent = vec![Reply::Silent; requests.len()];
    let report = score_peer_replies(&spec(), &requests, &silent, &silent, false);
    assert_eq!(report.total.get(Level::N0).percent, Some(100.0));
}

#[test]
fn a_reply_missing_on_one_side_is_not_identical() {
    let requests = vec![request(OP_STATUS)];
    let reference = vec![Reply::Message(status_response(1, 1, 0xAA))];
    let candidate = vec![Reply::Silent];
    let report = score_peer_replies(&spec(), &requests, &reference, &candidate, false);
    assert_eq!(report.total.get(Level::N0).percent, Some(0.0));
    assert_eq!(report.total.get(Level::N1).percent, Some(0.0));
}

#[tokio::test]
async fn a_dialing_device_is_refused_by_the_dialing_mode() {
    let config = DiffConfig {
        reference: spawn_tcp_server(Behavior::default()).await,
        candidate: spawn_tcp_server(Behavior::default()).await,
        options: tcp_options(),
    };
    let client_spec = spec_with(Transport::Tcp, DeviceRole::Client);
    let error = run_fidelity_targets(&client_spec, &requests(), &config)
        .await
        .unwrap_err();
    assert!(matches!(error, DiffError::UnsupportedDeviceRole));
}
