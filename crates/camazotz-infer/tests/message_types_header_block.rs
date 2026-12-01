//! Chave de tipo em protocolos de bloco de cabeçalhos com cliente de cabeçalhos variáveis, nas três capturas de cada
//! corpus (`soapweb`, `streamctl` e `playvariant`, cada captura com sua semente).

use std::collections::BTreeSet;
use std::path::PathBuf;

use camazotz_capture::{Capture, DeviceRole, Options};
use camazotz_infer::{DEFAULT_MAX_FLOW_BYTES, Flow, TypeAnalysis, analyze, infer_spec, infer_types};
use camazotz_spec::{DeviceRole as SpecRole, MessageRole, Protocol, SemanticClass, Transport};

const RUNS: [&str; 3] = ["capture.pcap", "capture-b.pcap", "capture-c.pcap"];

fn flows(corpus: &str, run: &str) -> Vec<Flow> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../corpus")
        .join(corpus)
        .join(run);
    let capture = Capture::open(path).expect("open the corpus capture");
    let messages = capture
        .messages(Options::new(DeviceRole::Server))
        .expect("start reading");
    Flow::collect(messages, DEFAULT_MAX_FLOW_BYTES).expect("read the messages")
}

fn analyse(corpus: &str, run: &str) -> TypeAnalysis {
    let flows = flows(corpus, run);
    let analysis = infer_types(&flows, &analyze(&flows));
    assert!(
        analysis.unassigned.is_empty(),
        "{corpus}/{run}: {:?}",
        analysis.unassigned
    );
    analysis
}

/// Os tipos do sentido pedido: (índice do token, separador, valor).
fn keys(corpus: &str, run: &str, role: MessageRole) -> BTreeSet<(usize, u8, String)> {
    analyse(corpus, run)
        .types
        .iter()
        .filter(|kind| kind.role == role)
        .map(|kind| {
            let key = kind.type_key.as_ref();
            let key = key.unwrap_or_else(|| panic!("{corpus}/{run}: {} has no text key", kind.id));
            (key.index, key.separator, key.value.clone())
        })
        .collect()
}

fn expected(index: usize, values: &[&str]) -> BTreeSet<(usize, u8, String)> {
    values.iter().map(|value| (index, b' ', (*value).to_owned())).collect()
}

#[test]
fn given_varying_client_headers_when_inferring_then_the_method_is_the_key_in_every_capture() {
    let methods = ["OPTIONS", "DESCRIBE", "SETUP", "PLAY", "GET_PARAMETER", "TEARDOWN"];
    for run in RUNS {
        assert_eq!(
            keys("streamctl", run, MessageRole::Request),
            expected(0, &methods),
            "{run}"
        );
        assert_eq!(
            keys("streamctl", run, MessageRole::Response),
            expected(1, &["200", "401"]),
            "{run}"
        );
    }
}

#[test]
fn given_several_actions_per_path_when_inferring_then_each_action_is_a_type_in_every_capture() {
    let actions = [
        "/svc/device#GetClock",
        "/svc/device#GetDeviceInfo",
        "/svc/device#GetServices",
        "/svc/event#PullMessages",
        "/svc/event#Subscribe",
        "/svc/media#GetProfiles",
        "/svc/media#GetStreamAddress",
        "/svc/motion#GetStatus",
        "/svc/motion#Stop",
    ];
    let expected: BTreeSet<String> = actions.iter().map(|action| format!("to_device.key_{action}")).collect();
    for run in RUNS {
        let ids: BTreeSet<String> = analyse("soapweb", run)
            .types
            .into_iter()
            .filter(|kind| kind.role == MessageRole::Request)
            .map(|kind| kind.id)
            .collect();
        assert_eq!(ids, expected, "{run}");
    }
}

#[test]
fn given_bodies_of_many_lengths_when_inferring_then_the_path_is_the_key_in_every_capture() {
    let paths = ["/svc/device", "/svc/media", "/svc/event", "/svc/motion"];
    for run in RUNS {
        assert_eq!(keys("soapweb", run, MessageRole::Request), expected(1, &paths), "{run}");
    }
}

#[test]
fn given_a_status_shared_by_several_operations_when_linking_then_no_operation_is_left_unanswered() {
    for corpus in ["soapweb", "streamctl"] {
        for run in RUNS {
            let types = analyse(corpus, run).types;
            let requests: BTreeSet<&str> = types
                .iter()
                .filter(|kind| kind.role == MessageRole::Request)
                .map(|kind| kind.id.as_str())
                .collect();
            let answered: BTreeSet<&str> = types
                .iter()
                .filter_map(|kind| kind.responds_to.as_ref())
                .flat_map(|pairing| pairing.links().map(|(request, _)| request))
                .collect();
            assert_eq!(answered, requests, "{corpus}/{run}");
        }
    }
}

#[test]
fn given_status_replies_with_different_headers_when_inferring_then_each_header_list_is_a_type() {
    for run in RUNS {
        let analysis = analyse("playvariant", run);
        // OPTIONS, SETUP e o grupo de `Session`, com ou sem `Stream-Info` no fim.
        let responses = analysis.types.iter().filter(|kind| kind.role == MessageRole::Response);
        assert_eq!(responses.count(), 3, "{run}");
    }
}

#[test]
fn given_a_session_id_only_some_replies_carry_when_inferring_then_it_is_volatile_in_every_capture() {
    for run in RUNS {
        let protocol = Protocol {
            name: "corpus-playvariant".to_owned(),
            transport: Transport::Tcp,
            device_role: SpecRole::Server,
            port: Some(7440),
            decryption: None,
        };
        let spec = infer_spec(protocol, &flows("playvariant", run)).expect("a valid specification");
        // A resposta de SETUP, a única que atribui o id: 8 dígitos que mudam de uma sessão para outra.
        let volatile = spec
            .messages
            .iter()
            .filter(|message| message.role == MessageRole::Response)
            .flat_map(|message| &message.fields)
            .any(|field| field.semantics == SemanticClass::Volatile && field.width == 8);
        assert!(volatile, "{run}");
    }
}
