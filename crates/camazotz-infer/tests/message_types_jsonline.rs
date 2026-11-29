//! Etapa de tipos em JSON por linha, com mensagens montadas aqui: o tipo do pedido é o valor de `method`, a resposta
//! (sem método) é um tipo só e o pareamento sai do id ecoado.

use camazotz_capture::{Direction, SessionId};
use camazotz_infer::{Flow, TypeAnalysis, analyze, infer_types};
use camazotz_spec::MessageRole;

const METHODS: [&str; 6] = [
    "get_status",
    "get_item",
    "set_item",
    "list_items",
    "get_config",
    "sync_clock",
];

fn flows(sessions: usize, per_session: usize) -> Vec<Flow> {
    let mut flows = Vec::new();
    for session in 0..sessions {
        let requests: Vec<Vec<u8>> = (0..per_session)
            .map(|n| {
                let method = METHODS[(n + session) % METHODS.len()];
                format!(
                    "{{\"id\":{},\"method\":\"{method}\",\"params\":[{}]}}\n",
                    n + 1,
                    n * 11 % 7
                )
                .into_bytes()
            })
            .collect();
        let responses: Vec<Vec<u8>> = (0..per_session)
            .map(|n| {
                // Um quarto das respostas é erro: o objeto ganha uma segunda forma, como no tráfego real.
                if n % 4 == 3 {
                    format!(
                        "{{\"id\":{},\"error\":{{\"code\":-32602,\"message\":\"invalid params\"}}}}\n",
                        n + 1
                    )
                } else {
                    format!("{{\"id\":{},\"result\":[{{\"value\":{}}}]}}\n", n + 1, n * 5 % 9)
                }
                .into_bytes()
            })
            .collect();
        let request_refs: Vec<&[u8]> = requests.iter().map(Vec::as_slice).collect();
        let response_refs: Vec<&[u8]> = responses.iter().map(Vec::as_slice).collect();
        let id = SessionId(session as u64);
        flows.push(Flow::datagrams(id, Direction::ToDevice, &request_refs));
        flows.push(Flow::datagrams(id, Direction::FromDevice, &response_refs));
    }
    flows
}

fn analyse(flows: &[Flow]) -> TypeAnalysis {
    infer_types(flows, &analyze(flows))
}

#[test]
fn given_json_lines_with_few_exchanges_per_method_when_inferring_then_each_method_is_a_request_type() {
    let analysis = analyse(&flows(2, 18));

    let mut requests: Vec<&str> = analysis
        .types
        .iter()
        .filter(|kind| kind.role == MessageRole::Request)
        .filter_map(|kind| kind.type_key.as_ref().map(|key| key.value.as_str()))
        .collect();
    requests.sort_unstable();
    let mut expected = METHODS.to_vec();
    expected.sort_unstable();

    assert_eq!(requests, expected);
}

#[test]
fn given_json_lines_when_inferring_then_responses_keep_their_own_shape_and_are_not_split_by_method() {
    let analysis = analyse(&flows(2, 18));

    let mut responses: Vec<(&str, usize, usize)> = analysis
        .types
        .iter()
        .filter(|kind| kind.role == MessageRole::Response)
        .map(|kind| {
            let key = kind.type_key.as_ref().map_or("", |key| key.value.as_str());
            (
                key,
                kind.messages.len(),
                kind.responds_to.as_ref().map_or(0, |pairing| pairing.also.len() + 1),
            )
        })
        .collect();
    responses.sort_unstable();

    // `result` e `error` são as duas formas da resposta; cada uma responde a todos os métodos, nenhuma a um só: o
    // terceiro número é a quantidade de tipos de pedido a que a resposta é ligada.
    let methods = analysis
        .types
        .iter()
        .filter(|kind| kind.role == MessageRole::Request)
        .count();
    assert!(methods > 1);
    assert_eq!(responses, vec![("error", 8, methods), ("result", 28, methods)]);
}

/// Respostas sem id: nada confirma a que método cada uma responde, então o vínculo múltiplo não sai.
fn flows_without_echoed_id(sessions: usize, per_session: usize) -> Vec<Flow> {
    (0..sessions)
        .flat_map(|session| {
            let requests: Vec<Vec<u8>> = (0..per_session)
                .map(|n| {
                    let method = METHODS[(n + session) % METHODS.len()];
                    format!(
                        "{{\"id\":{},\"method\":\"{method}\",\"params\":[{}]}}\n",
                        n + 1,
                        n * 11 % 7
                    )
                    .into_bytes()
                })
                .collect();
            let responses: Vec<Vec<u8>> = (0..per_session)
                .map(|n| format!("{{\"result\":[{{\"value\":{}}}]}}\n", n * 5 % 9).into_bytes())
                .collect();
            let request_refs: Vec<&[u8]> = requests.iter().map(Vec::as_slice).collect();
            let response_refs: Vec<&[u8]> = responses.iter().map(Vec::as_slice).collect();
            let id = SessionId(session as u64);
            [
                Flow::datagrams(id, Direction::ToDevice, &request_refs),
                Flow::datagrams(id, Direction::FromDevice, &response_refs),
            ]
        })
        .collect()
}

#[test]
fn given_json_lines_with_no_echoed_id_when_the_multiple_link_fails_then_it_warns_and_tries_the_single_link() {
    let analysis = analyse(&flows_without_echoed_id(2, 18));

    let warning = analysis
        .warnings
        .iter()
        .find(|warning| warning.contains("echoed id"))
        .unwrap_or_else(|| panic!("no warning about the echoed id: {:?}", analysis.warnings));
    assert!(
        warning.contains("single") || warning.contains("most common"),
        "{warning}"
    );
    // Segue para o vínculo simples: ou liga a um só tipo de pedido, ou avisa que a divisão impede o vínculo.
    let linked = analysis
        .types
        .iter()
        .filter(|kind| kind.role == MessageRole::Response)
        .any(|kind| kind.responds_to.is_some());
    let split_warning = analysis
        .warnings
        .iter()
        .any(|warning| warning.contains("split among several"));
    assert!(linked || split_warning, "{:?}", analysis.warnings);
}
