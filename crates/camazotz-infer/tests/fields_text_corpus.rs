//! Campos de texto de largura variável sobre o corpus público `textrpc`.

use std::path::PathBuf;

use camazotz_capture::{Capture, DeviceRole, Options};
use camazotz_infer::{DEFAULT_MAX_FLOW_BYTES, Flow, infer_spec};
use camazotz_spec::{DeviceRole as SpecRole, MessageRole, MessageType, Protocol, SemanticClass, Spec, Transport};

fn textrpc_spec() -> Spec {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/textrpc/capture.pcap");
    let capture = Capture::open(path).expect("abrir a captura do corpus");
    let messages = capture
        .messages(Options::new(DeviceRole::Client))
        .expect("iniciar a leitura");
    let flows = Flow::collect(messages, DEFAULT_MAX_FLOW_BYTES).expect("ler as mensagens");
    let protocol = Protocol {
        name: "corpus-textrpc".to_owned(),
        transport: Transport::Tcp,
        device_role: SpecRole::Client,
        port: Some(7400),
        decryption: None,
    };
    infer_spec(protocol, &flows).expect("especificação válida")
}

fn of_role(spec: &Spec, role: MessageRole) -> Vec<&MessageType> {
    spec.messages.iter().filter(|message| message.role == role).collect()
}

fn classes(message: &MessageType, class: SemanticClass) -> usize {
    message.fields.iter().filter(|field| field.semantics == class).count()
}

#[test]
fn given_the_textrpc_corpus_when_inferring_then_there_is_one_request_and_one_response_type_per_path() {
    let spec = textrpc_spec();
    assert_eq!(of_role(&spec, MessageRole::Request).len(), 12);
    assert_eq!(of_role(&spec, MessageRole::Response).len(), 12);
}

#[test]
fn given_the_transaction_id_when_inferring_then_the_request_counts_and_the_response_echoes_it() {
    let spec = textrpc_spec();
    for request in of_role(&spec, MessageRole::Request) {
        assert_eq!(request.fields[1].semantics, SemanticClass::Counter, "{}", request.id);
        assert_eq!(request.fields[1].width, 6, "{}", request.id);
    }
    for response in of_role(&spec, MessageRole::Response) {
        assert_eq!(response.fields[1].semantics, SemanticClass::Echo, "{}", response.id);
        assert_eq!(response.fields[1].width, 6, "{}", response.id);
    }
}

#[test]
fn given_date_and_time_when_inferring_then_every_message_has_two_timestamp_fields() {
    let spec = textrpc_spec();
    for message in &spec.messages {
        assert_eq!(classes(message, SemanticClass::Timestamp), 2, "{}", message.id);
    }
}

#[test]
fn given_the_client_endpoint_when_inferring_then_the_request_marks_it_volatile() {
    let spec = textrpc_spec();
    for request in of_role(&spec, MessageRole::Request) {
        assert_eq!(classes(request, SemanticClass::Volatile), 1, "{}", request.id);
    }
}

#[test]
fn given_the_decimal_body_length_when_inferring_then_a_size_field_is_found_in_the_types_where_the_body_varies() {
    let spec = textrpc_spec();
    let with_size = spec
        .messages
        .iter()
        .filter(|message| classes(message, SemanticClass::Size) == 1)
        .count();
    assert!(with_size > 0, "nenhum campo de tamanho decimal");
}
