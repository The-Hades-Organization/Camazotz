//! Campos do corpo JSON sobre o corpus `textrpc`: esquema por caminho, classes e round trip da especificação.

use std::path::PathBuf;

use camazotz_capture::{Capture, DeviceRole, Options};
use camazotz_infer::{DEFAULT_MAX_FLOW_BYTES, Flow, infer_spec};
use camazotz_spec::{
    DeviceRole as SpecRole, JsonClass, JsonField, JsonTimestampFormat, JsonType, MessageBody, Protocol, Spec, Transport,
};

fn textrpc_spec() -> Spec {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/textrpc/capture.pcap");
    let capture = Capture::open(path).expect("abrir a captura do corpus");
    let messages = capture
        .messages(Options::new(DeviceRole::Client))
        .expect("iniciar a leitura");
    let flows = Flow::collect(messages, DEFAULT_MAX_FLOW_BYTES).expect("ler as mensagens");
    let protocol = Protocol {
        name: "corpus-textrpc".to_string(),
        transport: Transport::Tcp,
        device_role: SpecRole::Client,
        port: Some(7400),
        decryption: None,
    };
    infer_spec(protocol, &flows).expect("especificação válida")
}

fn fields_of(body: &MessageBody) -> &[JsonField] {
    body.schema.json_fields()
}

fn find<'a>(spec: &'a Spec, path: &str) -> Vec<(&'a MessageBody, &'a JsonField)> {
    spec.bodies
        .iter()
        .flat_map(|body| fields_of(body).iter().map(move |field| (body, field)))
        .filter(|(_, field)| field.path == path)
        .collect()
}

#[test]
fn given_the_textrpc_capture_when_inferring_then_message_types_with_a_json_body_get_a_schema() {
    let spec = textrpc_spec();
    assert!(!spec.bodies.is_empty(), "nenhum corpo JSON achado");
    for body in &spec.bodies {
        let message = spec
            .messages
            .iter()
            .find(|m| m.id == body.message)
            .expect("tipo do corpo");
        assert!(body.field < message.fields.len());
        assert!(fields_of(body).iter().any(|field| field.path != "$"));
    }
}

#[test]
fn given_a_time_sync_response_when_inferring_then_epoch_is_a_timestamp_in_seconds_and_at_is_iso() {
    let spec = textrpc_spec();
    let epoch = find(&spec, "$.epoch");
    let response = epoch
        .iter()
        .find(|(body, field)| {
            matches!(
                field.semantics,
                JsonClass::Timestamp {
                    format: JsonTimestampFormat::EpochSeconds
                }
            ) && find(&spec, "$.at")
                .iter()
                .any(|(other, _)| other.message == body.message)
        })
        .expect("epoch de resposta como timestamp em segundos");
    assert_eq!(response.1.json_type, JsonType::Integer);
    let at = find(&spec, "$.at");
    assert!(at.iter().any(|(_, field)| matches!(
        field.semantics,
        JsonClass::Timestamp {
            format: JsonTimestampFormat::Iso8601
        }
    )));
}

#[test]
fn given_the_time_sync_request_when_inferring_then_its_epoch_is_a_timestamp_too() {
    let spec = textrpc_spec();
    let epochs = find(&spec, "$.epoch");
    assert!(epochs.len() >= 2, "pedido e resposta trazem epoch");
    assert!(epochs.iter().all(|(_, field)| matches!(
        field.semantics,
        JsonClass::Timestamp {
            format: JsonTimestampFormat::EpochSeconds
        }
    )));
}

#[test]
fn given_a_boolean_field_that_never_changes_when_inferring_then_it_is_a_constant() {
    let spec = textrpc_spec();
    let alive = find(&spec, "$.alive");
    let (_, field) = alive.first().expect("campo alive do keepalive");
    assert_eq!(field.json_type, JsonType::Bool);
    assert_eq!(
        field.semantics,
        JsonClass::Constant {
            value: serde_json::Value::Bool(true)
        }
    );
}

#[test]
fn given_a_key_echoed_by_the_response_when_inferring_then_it_is_an_echo_of_the_request_path() {
    let spec = textrpc_spec();
    let echoes = find(&spec, "$.key");
    assert!(
        echoes.iter().any(|(_, field)| matches!(
            &field.semantics,
            JsonClass::Echo { request_path } if request_path == "$.key"
        )),
        "{echoes:#?}"
    );
}

#[test]
fn given_a_spec_with_json_bodies_when_round_tripping_then_it_comes_back_equal() {
    let spec = textrpc_spec();
    let json = spec.to_json().expect("serializar");
    let back = Spec::from_json(&json).expect("ler de volta");
    assert_eq!(back.bodies.len(), spec.bodies.len());
    for (a, b) in back.bodies.iter().zip(&spec.bodies) {
        for (fa, fb) in a.schema.json_fields().iter().zip(b.schema.json_fields()) {
            assert_eq!(fa, fb, "campo {}", fb.path);
        }
    }
    assert_eq!(back, spec);
    assert_eq!(back.to_json().expect("serializar de novo"), json);
}

#[test]
fn given_the_same_capture_when_inferring_twice_then_the_bodies_are_identical() {
    assert_eq!(textrpc_spec().bodies, textrpc_spec().bodies);
}
