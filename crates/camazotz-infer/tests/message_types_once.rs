//! Tipos de chave textual vistos uma vez só, com mensagens montadas aqui: uma sessão, o primeiro pedido (handshake)
//! uma vez, outros recursos uma vez e outros várias vezes.

use camazotz_capture::{Direction, SessionId};
use camazotz_infer::{Flow, PairingMethod, TypeAnalysis, analyze, infer_spec, infer_types};
use camazotz_spec::{DeviceRole, MessageRole, Protocol, SemanticClass, Spec, Transport};

const HANDSHAKE: &str = "/Session/Hello";
const ONCE: &str = "/Device/Info";
const COMMON: [&str; 2] = ["/Device/Status", "/Device/Config"];

/// Início, id de transação, endereço, caminho (a chave), tamanho decimal, corpo, hora e fim.
fn message(id: usize, address: &str, path: &str) -> Vec<u8> {
    let body = format!("{{\"n\":{id:06}}}");
    format!(
        "\x01{id:06}\x00{address}\x00{path}\x00{:05}\x00{body}\x0014/03/2026\x0010:{:02}:{:02}\x04",
        body.len(),
        id * 7 / 60 % 60,
        id * 7 % 60
    )
    .into_bytes()
}

/// Uma sessão em que o pedido `n` usa `paths[n]` e a resposta repete id e caminho.
fn session(paths: &[String]) -> Vec<Flow> {
    let requests: Vec<Vec<u8>> = paths
        .iter()
        .enumerate()
        .map(|(n, path)| message(n + 1, "10.0.0.7:40001", path))
        .collect();
    let responses: Vec<Vec<u8>> = paths
        .iter()
        .enumerate()
        .map(|(n, path)| message(n + 1, "10.0.0.1:9000", path))
        .collect();
    let requests: Vec<&[u8]> = requests.iter().map(Vec::as_slice).collect();
    let responses: Vec<&[u8]> = responses.iter().map(Vec::as_slice).collect();
    vec![
        Flow::datagrams(SessionId(0), Direction::ToDevice, &requests),
        Flow::datagrams(SessionId(0), Direction::FromDevice, &responses),
    ]
}

fn stable_session() -> Vec<String> {
    let mut paths = vec![HANDSHAKE.to_string()];
    paths.extend((0..24).map(|n| COMMON[n % 2].to_string()));
    paths.insert(10, ONCE.to_string());
    paths
}

fn analyse(flows: &[Flow]) -> TypeAnalysis {
    infer_types(flows, &analyze(flows))
}

fn spec_of(flows: &[Flow]) -> Spec {
    let protocol = Protocol {
        name: "target-01".to_string(),
        transport: Transport::Tcp,
        device_role: DeviceRole::Client,
        port: Some(9000),
        decryption: None,
    };
    infer_spec(protocol, flows).expect("especificação válida")
}

#[test]
fn given_a_handshake_seen_once_when_inferring_then_it_is_a_type_in_both_directions() {
    let analysis = analyse(&session(&stable_session()));

    for (direction, role) in [
        (Direction::ToDevice, MessageRole::Request),
        (Direction::FromDevice, MessageRole::Response),
    ] {
        let kind = analysis
            .types
            .iter()
            .find(|kind| {
                kind.direction == direction && kind.type_key.as_ref().is_some_and(|key| key.value == HANDSHAKE)
            })
            .unwrap_or_else(|| panic!("handshake sem tipo no sentido {direction:?}: {:?}", analysis.types));
        assert_eq!(kind.role, role);
        assert_eq!(kind.messages.len(), 1);
        assert!(
            kind.evidence.iter().any(|line| line.contains("in 1 of")),
            "{:?}",
            kind.evidence
        );
    }
    assert!(analysis.unassigned.is_empty(), "{:?}", analysis.unassigned);
}

#[test]
fn given_a_single_occurrence_when_inferring_then_its_confidence_is_below_the_recurring_types() {
    let analysis = analyse(&session(&stable_session()));
    let confidence_of = |value: &str| {
        analysis
            .types
            .iter()
            .find(|kind| {
                kind.direction == Direction::ToDevice && kind.type_key.as_ref().is_some_and(|key| key.value == value)
            })
            .map(|kind| kind.confidence)
            .expect("tipo")
    };

    assert!(confidence_of(HANDSHAKE) < confidence_of(COMMON[0]));
    assert!(confidence_of(ONCE) < confidence_of(COMMON[1]));
}

#[test]
fn given_single_occurrences_when_pairing_then_the_transaction_echo_links_their_responses() {
    let analysis = analyse(&session(&stable_session()));

    let summary = analysis.pairing.as_ref().expect("pareamento");
    assert!(
        matches!(summary.method, PairingMethod::TokenEcho { .. }),
        "{:?}",
        summary.method
    );
    for value in [HANDSHAKE, ONCE] {
        let response = analysis
            .types
            .iter()
            .find(|kind| {
                kind.direction == Direction::FromDevice && kind.type_key.as_ref().is_some_and(|key| key.value == value)
            })
            .expect("resposta");
        let link = response.responds_to.as_ref().expect("ligação");
        assert_eq!(link.request_type, format!("to_device.key_{value}"));
        assert_eq!(link.pairs.len(), 1);
    }
}

#[test]
fn given_a_single_occurrence_when_building_the_spec_then_the_type_has_the_header_fields_of_its_siblings() {
    let spec = spec_of(&session(&stable_session()));

    let handshake = spec
        .messages
        .iter()
        .find(|message| message.id == format!("from_device.key_{HANDSHAKE}"))
        .expect("handshake");
    let sibling = spec
        .messages
        .iter()
        .find(|message| message.id == format!("from_device.key_{}", COMMON[0]))
        .expect("irmão");
    assert_eq!(handshake.fields.len(), sibling.fields.len());
    // O id de transação (eco) e a hora (timestamp) herdam a classe da mesma posição nos tipos com a mesma chave.
    let classes = |kind: &camazotz_spec::MessageType| -> Vec<&'static str> {
        kind.fields
            .iter()
            .map(|field| camazotz_infer::class_name(&field.semantics))
            .collect()
    };
    for (own, other) in classes(handshake).into_iter().zip(classes(sibling)) {
        if ["echo", "timestamp", "size", "counter", "volatile"].contains(&other) {
            assert_eq!(own, other);
        }
    }
    // Campos não dinâmicos ficam constantes de confiança baixa: nada de regra inventada a partir de uma amostra.
    for field in &handshake.fields {
        if let SemanticClass::Constant { .. } = field.semantics {
            assert!(
                field.confidence.get() < 0.6,
                "{} = {}",
                field.name,
                field.confidence.get()
            );
        }
        assert!(field.rule.is_none() || !matches!(field.semantics, SemanticClass::Constant { .. }));
    }
}

#[test]
fn given_no_stable_key_when_values_occur_once_then_rare_messages_do_not_become_types() {
    // Cada pedido tem um caminho diferente: nenhum token recorre, então nenhuma chave e nenhum tipo por valor.
    let paths: Vec<String> = (0..20).map(|n| format!("/Resource/{n}")).collect();

    let analysis = analyse(&session(&paths));

    assert!(
        analysis.types.iter().all(|kind| kind.type_key.is_none()),
        "{:?}",
        analysis.types
    );
}

/// Como `message`, com um token de escopo depois do caminho; o handshake não o tem. O id vem colado ao endereço no
/// pedido e ao serial na resposta, sem separador.
fn laid_out(id: usize, glued: &str, tail: &str, path: &str, scoped: bool) -> Vec<u8> {
    let body = format!("{{\"n\":{id:06}}}");
    let scope = if scoped { "api\x00" } else { "" };
    format!(
        "\x01{id:06}{glued}\x00{tail}{path}\x00{scope}{:05}\x00{body}\x0014/03/2026\x0010:{:02}:{:02}\x04",
        body.len(),
        id * 7 / 60 % 60,
        id * 7 % 60
    )
    .into_bytes()
}

fn glued_session(paths: &[String]) -> Vec<Flow> {
    let scoped = |path: &String| path != HANDSHAKE;
    let requests: Vec<Vec<u8>> = paths
        .iter()
        .enumerate()
        .map(|(n, path)| laid_out(n + 1, "10.0.0.7:40001", "REQ\x00", path, scoped(path)))
        .collect();
    let responses: Vec<Vec<u8>> = paths
        .iter()
        .enumerate()
        .map(|(n, path)| laid_out(n + 1, "SER0001X\x0010.0.0.7:40001", "RSP\x00", path, scoped(path)))
        .collect();
    let requests: Vec<&[u8]> = requests.iter().map(Vec::as_slice).collect();
    let responses: Vec<&[u8]> = responses.iter().map(Vec::as_slice).collect();
    vec![
        Flow::datagrams(SessionId(0), Direction::ToDevice, &requests),
        Flow::datagrams(SessionId(0), Direction::FromDevice, &responses),
    ]
}

fn class_at(spec: &Spec, id: &str, offset: usize) -> (&'static str, Option<camazotz_spec::FieldRule>) {
    let message = spec.messages.iter().find(|message| message.id == id).expect("tipo");
    let field = message
        .fields
        .iter()
        .find(|field| field.offset == offset)
        .unwrap_or_else(|| panic!("sem campo em {offset}: {:?}", message.fields));
    (camazotz_infer::class_name(&field.semantics), field.rule)
}

#[test]
fn given_a_glued_id_and_a_handshake_with_another_layout_when_building_the_spec_then_the_id_is_split_and_echoed() {
    let spec = spec_of(&glued_session(&stable_session()));

    // Pedido: byte de início, id (6 dígitos), endereço colado ao id.
    let request = format!("to_device.key_{HANDSHAKE}");
    assert_eq!(class_at(&spec, &request, 1).0, "counter");
    assert_eq!(class_at(&spec, &request, 7).0, "volatile");
    // Resposta: id, serial colado ao id, endereço depois do separador.
    let response = format!("from_device.key_{HANDSHAKE}");
    assert_eq!(class_at(&spec, &response, 1).0, "echo");
    assert_eq!(
        class_at(&spec, &response, 16).0,
        "echo",
        "o endereço da resposta repete o do pedido"
    );
}

#[test]
fn given_a_type_seen_once_with_fewer_tokens_than_its_siblings_when_building_the_spec_then_it_is_matched_by_token() {
    let spec = spec_of(&glued_session(&stable_session()));

    // O handshake não tem o token de escopo: data e hora ficam em outro número de campos, mas com a mesma classe.
    let handshake = spec
        .messages
        .iter()
        .find(|message| message.id == format!("from_device.key_{HANDSHAKE}"))
        .expect("handshake");
    let sibling = spec
        .messages
        .iter()
        .find(|message| message.id == format!("from_device.key_{}", COMMON[0]))
        .expect("irmão");
    assert!(handshake.fields.len() < sibling.fields.len());
    let tail = |kind: &camazotz_spec::MessageType| -> Vec<&'static str> {
        kind.fields
            .iter()
            .rev()
            .take(5)
            .map(|field| camazotz_infer::class_name(&field.semantics))
            .collect()
    };
    assert_eq!(tail(handshake), tail(sibling));
    assert_eq!(tail(handshake)[0..3], ["constant", "timestamp", "constant"]);
}
