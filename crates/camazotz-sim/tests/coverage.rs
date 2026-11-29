//! Cobertura de uma especificação sobre capturas sintéticas (mensagens já separadas).

mod diff_support;

use camazotz_sim::{CapturedMessage, UnexplainedReason, measure_coverage};
use camazotz_spec::Direction;
use diff_support::*;

fn to_device(bytes: Vec<u8>) -> CapturedMessage {
    CapturedMessage {
        direction: Direction::ClientToDevice,
        bytes,
    }
}

fn from_device(bytes: Vec<u8>) -> CapturedMessage {
    CapturedMessage {
        direction: Direction::DeviceToClient,
        bytes,
    }
}

#[test]
fn capture_that_follows_the_spec_is_fully_explained() {
    let capture = vec![
        to_device(request(OP_STATUS)),
        from_device(status_response(0, 1, 0x10)),
        to_device(request(OP_ACK)),
        from_device(ack_response(1)),
    ];
    let report = measure_coverage(&spec(), &capture);
    assert_eq!(report.total, 4);
    assert_eq!(report.explained, 4);
    assert_eq!(report.explained_percent, Some(100.0));
    assert!(report.unexplained.is_empty());
    assert_eq!(report.by_type.len(), 4);
}

#[test]
fn unknown_opcode_has_no_matching_type() {
    let capture = vec![to_device(request(OP_UNKNOWN)), from_device(status_response(0, 1, 0))];
    let report = measure_coverage(&spec(), &capture);
    assert_eq!(report.explained, 1);
    assert_eq!(report.unexplained.len(), 1);
    assert_eq!(report.unexplained[0].index, 0);
    assert_eq!(report.unexplained[0].reason, UnexplainedReason::NoMatchingType);
}

#[test]
fn message_of_a_known_type_with_a_field_outside_the_rules_is_unexplained() {
    let mut bad_mode = status_response(0, 1, 0);
    bad_mode[4] = 5;
    let report = measure_coverage(&spec(), &[from_device(bad_mode)]);
    assert_eq!(report.explained, 0);
    let UnexplainedReason::FieldsOutsideRules {
        message_type,
        violations,
    } = &report.unexplained[0].reason
    else {
        panic!("expected a field violation");
    };
    assert_eq!(message_type, "status-response");
    assert_eq!(violations.len(), 1);
    assert_eq!(violations[0].field, "mode");
}

#[test]
fn counter_that_goes_back_is_outside_the_rules() {
    let capture = vec![
        from_device(status_response(3, 1, 0)),
        from_device(status_response(4, 1, 0)),
        from_device(status_response(2, 1, 0)),
    ];
    let report = measure_coverage(&spec(), &capture);
    assert_eq!(report.explained, 2);
    assert_eq!(report.unexplained[0].index, 2);
}

#[test]
fn direction_matters_when_matching() {
    // Uma resposta marcada como pedido não é explicada por nenhum tipo de pedido.
    let report = measure_coverage(&spec(), &[to_device(status_response(0, 1, 0))]);
    assert_eq!(report.explained, 0);
}

#[test]
fn truncated_message_is_unexplained() {
    let report = measure_coverage(&spec(), &[from_device(vec![0xCA, OP_STATUS, 6])]);
    assert_eq!(report.explained, 0);
}

#[test]
fn empty_capture_has_no_percentage() {
    let report = measure_coverage(&spec(), &[]);
    assert_eq!(report.total, 0);
    assert_eq!(report.explained_percent, None);
}

#[test]
fn report_serializes_to_json_with_the_unexplained_list() {
    let report = measure_coverage(&spec(), &[to_device(request(OP_UNKNOWN))]);
    let value: serde_json::Value = serde_json::from_str(&report.to_json().expect("json")).expect("valid json");
    assert_eq!(value["explained_percent"], 0.0);
    assert_eq!(value["unexplained"][0]["reason"]["kind"], "no_matching_type");
    assert_eq!(value["unexplained"][0]["preview"], "ac09");
}
