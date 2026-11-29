//! Teste de aceitação: scripts de cliente contra servidores sintéticos em loopback.

mod diff_support;

use camazotz_sim::{DiffError, Expectation, Reply, ScriptStep, evaluate_script, run_acceptance};
use camazotz_spec::{DeviceRole, Transport};
use diff_support::*;

fn step(op: u8, expected: Vec<u8>) -> ScriptStep {
    ScriptStep {
        request: request(op),
        expect: Expectation::Response(expected),
    }
}

/// Sessão do cliente legítimo: um estado, um ack, outro estado, com o contador do servidor de teste.
fn script() -> Vec<ScriptStep> {
    vec![
        step(OP_STATUS, status_response(0, 1, 0xAA)),
        step(OP_ACK, ack_response(1)),
        step(OP_STATUS, status_response(2, 1, 0xAA)),
    ]
}

#[tokio::test]
async fn faithful_target_completes_the_session() {
    let target = spawn_tcp_server(Behavior::default()).await;
    let report = run_acceptance(&spec(), &script(), target, tcp_options())
        .await
        .expect("runs");
    assert!(report.completed);
    assert_eq!((report.steps, report.passed), (3, 3));
    assert_eq!(report.passed_percent, Some(100.0));
    assert_eq!(report.first_failure, None);
}

#[tokio::test]
async fn dynamic_fields_are_checked_by_rule_not_by_the_expected_bytes() {
    // O servidor de teste responde com o contador adiantado: a regra (cresce) vale, os bytes esperados não.
    let target = spawn_tcp_server(Behavior::default()).await;
    let mut steps = script();
    steps.insert(
        0,
        ScriptStep {
            request: request(OP_UNKNOWN),
            expect: Expectation::Silence,
        },
    );
    steps[1] = step(OP_STATUS, status_response(40, 1, 0xAA));
    let report = run_acceptance(&spec(), &steps, target, tcp_options())
        .await
        .expect("runs");
    assert!(report.completed, "{:?}", report.failures);
}

#[tokio::test]
async fn wrong_field_stops_the_session_from_completing() {
    let target = spawn_tcp_server(Behavior {
        bad_ack_size: true,
        ..Behavior::default()
    })
    .await;
    let report = run_acceptance(&spec(), &script(), target, tcp_options())
        .await
        .expect("runs");
    assert!(!report.completed);
    assert_eq!(report.passed, 2);
    assert_eq!(report.first_failure, Some(1));
    assert_eq!(report.failures[0].divergences[0].field, "length");
}

#[tokio::test]
async fn connection_that_ends_early_fails_the_rest_of_the_script() {
    let target = spawn_tcp_server(Behavior {
        close_after: Some(1),
        ..Behavior::default()
    })
    .await;
    let report = run_acceptance(&spec(), &script(), target, tcp_options())
        .await
        .expect("runs");
    assert!(!report.completed);
    assert_eq!(report.passed, 1);
    assert_eq!(report.failures.len(), 2);
    assert_eq!(report.first_failure, Some(1));
}

#[tokio::test]
async fn expected_silence_fails_when_the_target_answers() {
    let target = spawn_tcp_server(Behavior::default()).await;
    let steps = vec![ScriptStep {
        request: request(OP_STATUS),
        expect: Expectation::Silence,
    }];
    let report = run_acceptance(&spec(), &steps, target, tcp_options())
        .await
        .expect("runs");
    assert!(!report.completed);
}

#[tokio::test]
async fn expected_response_fails_when_the_target_stays_silent() {
    let target = spawn_tcp_server(Behavior::default()).await;
    let steps = vec![step(OP_UNKNOWN, status_response(0, 1, 0xAA))];
    let report = run_acceptance(&spec(), &steps, target, tcp_options())
        .await
        .expect("runs");
    assert!(!report.completed);
}

#[tokio::test]
async fn empty_script_does_not_count_as_completed() {
    let target = spawn_tcp_server(Behavior::default()).await;
    let report = run_acceptance(&spec(), &[], target, tcp_options()).await.expect("runs");
    assert!(!report.completed);
    assert_eq!(report.passed_percent, None);
}

#[tokio::test]
async fn device_that_dials_out_is_refused() {
    let target = spawn_tcp_server(Behavior::default()).await;
    let spec = spec_with(Transport::Tcp, DeviceRole::Client);
    let error = run_acceptance(&spec, &script(), target, tcp_options())
        .await
        .expect_err("refused");
    assert!(matches!(error, DiffError::UnsupportedDeviceRole));
}

#[test]
fn evaluation_without_replies_marks_every_step_as_not_run() {
    let report = evaluate_script(&spec(), &script(), &[]);
    assert_eq!(report.passed, 0);
    assert_eq!(report.failures.len(), 3);
}

#[test]
fn report_serializes_to_json() {
    let replies = [Reply::Message(status_response(0, 1, 0xAA))];
    let report = evaluate_script(&spec(), &script()[..1], &replies);
    let value: serde_json::Value = serde_json::from_str(&report.to_json().expect("json")).expect("valid json");
    assert_eq!(value["completed"], true);
    assert_eq!(value["passed_percent"], 100.0);
}
