//! Seletores inferidos de uma conversa sintética em texto: um tipo de pedido (o código) para vários recursos, cada um
//! com o corpo próprio na resposta. O caminho do recurso é ecoado e seleciona o corpo.

use camazotz_capture::{Direction, SessionId};
use camazotz_infer::{Flow, infer_spec};
use camazotz_spec::{DeviceRole, Protocol, SelectorSource, Spec, Transport};

const SESSIONS: usize = 4;
const PER_SESSION: usize = 30;
/// Mais caminhos que um quarto das mensagens: o caminho não vira chave de tipo, que fica só com o código.
const PATH_COUNT: usize = 40;

/// O caminho da troca `n` da captura inteira: cada um dos `PATH_COUNT` aparece o mesmo número de vezes, fora de ordem.
fn path_of(n: usize) -> String {
    format!("/items/{}", n * 7 % PATH_COUNT)
}

/// Pedido ou resposta: início, id de transação, endereço, código, caminho, tamanho decimal, corpo e fim.
fn message(id: usize, address: &str, path: &str, body: &str) -> Vec<u8> {
    format!(
        "\x01{}\x00{address}\x00000\x00{path}\x00{:05}\x00{body}\x04",
        txid(id),
        body.len()
    )
    .into_bytes()
}

/// Id de transação de seis letras espalhadas por um alfabeto de 52: cada posição passa de um quarto das mensagens em
/// valores distintos, então nenhuma vira código de operação do tipo.
fn txid(id: usize) -> String {
    let mut state = id as u64 + 1;
    (0..6)
        .map(|_| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let letter = (state >> 33) % 52;
            char::from(if letter < 26 {
                b'A' + letter as u8
            } else {
                b'a' + letter as u8 - 26
            })
        })
        .collect()
}

/// Largura fixa do corpo da resposta: o tamanho decimal não pode virar chave do tipo.
const RESPONSE_WIDTH: usize = 64;

/// Corpo do pedido: igual para todos os recursos.
fn request_body(id: usize) -> String {
    format!("{{\"ask\":{}}}", id % 3)
}

/// Corpo da resposta: as chaves dependem do recurso (a forma muda por caminho) e o valor muda a cada leitura.
fn response_body(path: &str, id: usize) -> String {
    let resource = path.trim_start_matches("/items/");
    let body = format!(
        "{{\"name_{resource}\":\"r{resource}\",\"reading_{resource}\":{}}}",
        100 + id % 17
    );
    format!("{body:<RESPONSE_WIDTH$}")
}

fn flows(body_by_path: bool) -> Vec<Flow> {
    let mut flows = Vec::new();
    for session in 0..SESSIONS {
        let client = format!("10.0.0.7:{}", 40_000 + session);
        let mut requests = Vec::new();
        let mut responses = Vec::new();
        for n in 0..PER_SESSION {
            let id = session * PER_SESSION + n + 1;
            let path = path_of(session * PER_SESSION + n);
            requests.push(message(id, &client, &path, &request_body(id)));
            let body = if body_by_path {
                response_body(&path, id)
            } else {
                format!("{:<RESPONSE_WIDTH$}", format!("{{\"reading\":{}}}", 100 + id % 17))
            };
            responses.push(message(id, "10.0.0.1:9000", &path, &body));
        }
        let requests: Vec<&[u8]> = requests.iter().map(Vec::as_slice).collect();
        let responses: Vec<&[u8]> = responses.iter().map(Vec::as_slice).collect();
        flows.push(Flow::datagrams(
            SessionId(session as u64),
            Direction::ToDevice,
            &requests,
        ));
        flows.push(Flow::datagrams(
            SessionId(session as u64),
            Direction::FromDevice,
            &responses,
        ));
    }
    flows
}

fn infer(body_by_path: bool) -> Spec {
    let protocol = Protocol {
        name: "synthetic-selector".to_owned(),
        transport: Transport::Udp,
        device_role: DeviceRole::Server,
        port: Some(9000),
        decryption: None,
    };
    infer_spec(protocol, &flows(body_by_path)).expect("valid specification")
}

#[test]
fn given_responses_that_depend_on_the_path_when_inferring_then_the_path_is_the_selector() {
    let spec = infer(true);

    assert_eq!(spec.selectors.len(), 1, "{:?}", spec.selectors);
    let entry = &spec.selectors[0];
    let request = spec
        .messages
        .iter()
        .find(|message| message.id == entry.message)
        .expect("request type");
    let sample = message(1, "10.0.0.7:1", "/items/5", &request_body(1));
    let [selector] = entry.selectors.as_slice() else {
        panic!("one selector expected: {entry:?}");
    };
    let read = selector.source.read(request, None, &sample);
    assert_eq!(read.as_deref(), Some(b"/items/5".as_slice()), "{:?}", selector.source);
    assert!(selector.echoed, "the path is copied to the response: {selector:?}");
    assert_eq!(selector.distinct_values, PATH_COUNT);
    assert!(selector.coverage > 0.9, "{selector:?}");
    assert!(selector.confidence.get() > 0.9, "{selector:?}");
    assert!(!selector.evidence.is_empty());
}

#[test]
fn given_the_same_response_for_every_path_when_inferring_then_there_is_no_selector() {
    assert!(infer(false).selectors.is_empty());
}

#[test]
fn given_a_unique_transaction_id_when_inferring_then_it_is_never_a_selector() {
    let spec = infer(true);

    for entry in &spec.selectors {
        let request = spec
            .messages
            .iter()
            .find(|message| message.id == entry.message)
            .expect("request type");
        let sample = message(123_456, "10.0.0.7:1", "/items/5", &request_body(1));
        for selector in &entry.selectors {
            if let SelectorSource::Field { .. } = selector.source {
                let read = selector.source.read(request, None, &sample);
                assert_ne!(read.as_deref(), Some(txid(123_456).as_bytes()), "{selector:?}");
            }
        }
    }
}

#[test]
fn given_a_selector_when_the_spec_round_trips_through_json_then_it_comes_back_equal() {
    let spec = infer(true);

    let json = spec.to_json().expect("serializes");
    let again = Spec::from_json(&json).expect("reads back");
    assert_eq!(again.selectors, spec.selectors);
}
