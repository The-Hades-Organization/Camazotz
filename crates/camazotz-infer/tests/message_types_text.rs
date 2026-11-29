//! Etapa de tipos em protocolos texto/híbridos, com mensagens montadas aqui (já separadas, sem depender do
//! enquadramento): chave de tipo textual no cabeçalho e pareamento pelo identificador de transação.

use camazotz_capture::{Direction, SessionId};
use camazotz_infer::{Flow, PairingMethod, TypeAnalysis, analyze, infer_types};
use camazotz_spec::{MessageRole, TypeKey};

const PATHS: [&str; 3] = ["/Device/Status", "/Device/Config", "/Session/Ping"];

/// Uma mensagem: início, id de transação, endereço do emissor, caminho (a chave), tamanho decimal, corpo, data, hora e
/// fim. O endereço traz a porta efêmera da sessão e a hora varia a cada mensagem.
fn message(id: usize, address: &str, path: &str, second: usize) -> Vec<u8> {
    let body = format!("{{\"n\":{id:06}}}");
    format!(
        "\x01{id:06}\x00{address}\x00{path}\x00{:05}\x00{body}\x0014/03/2026\x0010:{:02}:{:02}\x04",
        body.len(),
        second / 60 % 60,
        second % 60
    )
    .into_bytes()
}

/// Sessões que pedem e recebem: o pedido `n` da sessão `s` tem o caminho `path_of(n)` e a resposta repete id e caminho.
fn conversation(sessions: usize, per_session: usize, path_of: impl Fn(usize) -> &'static str) -> Vec<Flow> {
    let mut flows = Vec::new();
    for session in 0..sessions {
        let client = format!("10.0.0.7:{}", 40_000 + session);
        let requests: Vec<Vec<u8>> = (0..per_session)
            .map(|n| {
                let id = session * per_session + n + 1;
                message(id, &client, path_of(n), id * 13)
            })
            .collect();
        let responses: Vec<Vec<u8>> = (0..per_session)
            .map(|n| {
                let id = session * per_session + n + 1;
                message(id, "10.0.0.1:9000", path_of(n), id * 29)
            })
            .collect();
        let request_refs: Vec<&[u8]> = requests.iter().map(Vec::as_slice).collect();
        let response_refs: Vec<&[u8]> = responses.iter().map(Vec::as_slice).collect();
        flows.push(Flow::datagrams(
            SessionId(session as u64),
            Direction::ToDevice,
            &request_refs,
        ));
        flows.push(Flow::datagrams(
            SessionId(session as u64),
            Direction::FromDevice,
            &response_refs,
        ));
    }
    flows
}

fn analyse(flows: &[Flow]) -> TypeAnalysis {
    infer_types(flows, &analyze(flows))
}

fn key_of(path: &str) -> TypeKey {
    TypeKey {
        index: 2,
        separator: 0,
        value: path.to_owned(),
    }
}

#[test]
fn given_a_resource_path_in_the_header_when_inferring_then_the_path_is_the_type_key() {
    let analysis = analyse(&conversation(4, 15, |n| PATHS[n % 3]));

    let requests: Vec<_> = analysis
        .types
        .iter()
        .filter(|kind| kind.role == MessageRole::Request)
        .collect();
    assert_eq!(requests.len(), 3, "{:?}", analysis.types);
    for path in PATHS {
        let kind = requests
            .iter()
            .find(|kind| kind.type_key.as_ref() == Some(&key_of(path)))
            .unwrap_or_else(|| panic!("no request type keyed by {path}: {requests:?}"));
        assert_eq!(kind.id, format!("to_device.key_{path}"));
        assert_eq!(kind.opcode, None);
        assert_eq!(kind.messages.len(), 20);
    }
}

#[test]
fn given_a_response_repeating_the_request_path_when_inferring_then_it_shares_the_key_and_answers_that_request() {
    let analysis = analyse(&conversation(4, 15, |n| PATHS[n % 3]));

    for path in PATHS {
        let response = analysis
            .types
            .iter()
            .find(|kind| kind.role == MessageRole::Response && kind.type_key.as_ref() == Some(&key_of(path)))
            .unwrap_or_else(|| panic!("no response type keyed by {path}: {:?}", analysis.types));
        let link = response.responds_to.as_ref().expect("a link to the request type");
        assert_eq!(link.request_type, format!("to_device.key_{path}"));
    }
}

#[test]
fn given_a_transaction_id_repeated_in_the_response_when_pairing_then_the_token_echo_pairs_by_id() {
    let flows = conversation(4, 15, |n| PATHS[n % 3]);
    let analysis = analyse(&flows);

    let pairing = analysis.pairing.as_ref().expect("pairing");
    assert_eq!(pairing.method, PairingMethod::TokenEcho { separator: 0, index: 0 });
    let response = analysis
        .types
        .iter()
        .find(|kind| kind.role == MessageRole::Response)
        .expect("a response type");
    let link = response.responds_to.as_ref().expect("link");
    assert!(!link.pairs.is_empty());
    for (request, answer) in &link.pairs {
        let id_of = |index: usize| {
            let reference = &analysis.messages[index];
            flows[reference.flow].data[reference.range.clone()][1..7].to_vec()
        };
        assert_eq!(id_of(*request), id_of(*answer));
    }
}

#[test]
fn given_a_header_token_that_changes_on_every_message_when_inferring_then_no_type_key_is_reported() {
    // O caminho é constante: só o id de transação, o tamanho e a hora variam, e nenhum recorre em poucos grupos.
    let analysis = analyse(&conversation(4, 15, |_| PATHS[0]));

    assert!(
        analysis.types.iter().all(|kind| kind.type_key.is_none()),
        "{:?}",
        analysis.types
    );
}

#[test]
fn given_an_address_that_only_identifies_the_session_when_inferring_then_it_is_not_a_type_key() {
    // Com uma só sessão por tipo de endereço, a porta efêmera separa mensagens por sessão e não por tipo.
    let analysis = analyse(&conversation(5, 12, |_| PATHS[1]));

    assert!(
        analysis.types.iter().all(|kind| kind.type_key.is_none()),
        "{:?}",
        analysis.types
    );
}
