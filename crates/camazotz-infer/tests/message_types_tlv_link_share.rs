//! Limiar de participação da ligação de resposta TLV (`MIN_TLV_LINK_SHARE`, 10% dos pares da resposta): três tipos de
//! pedido dividem a tag externa e a resposta é uma só; quando só a ordem pareia, o tipo abaixo do limiar fica fora da
//! ligação, com id ecoado ele entra, e a evidência diz em que base os pares foram feitos. Mensagens montadas aqui, sem
//! corpus.

use camazotz_capture::{Direction, SessionId};
use camazotz_infer::{Flow, TypeAnalysis, analyze, infer_types};
use camazotz_spec::MessageRole;

const OP_GET: u8 = 0xA0;
const OP_GETNEXT: u8 = 0xA1;
const OP_SET: u8 = 0xA3;
const OP_RESPONSE: u8 = 0xA2;
const SESSIONS: usize = 8;
const PAIRS_PER_SESSION: usize = 14;

/// Bloco TLV de comprimento curto.
fn block(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag, u8::try_from(content.len()).expect("short length")];
    out.extend_from_slice(content);
    out
}

/// Envelope externo `30`, versão, comunidade e o bloco de segundo nível (a operação) com o id da transação.
fn message(operation: u8, id: u16, filler: usize) -> Vec<u8> {
    let letter = b'a' + u8::try_from(filler % 26).expect("letter");
    let mut pdu = block(0x02, &id.to_be_bytes());
    pdu.extend(block(0x04, &vec![letter; 4 + filler % 5]));
    let mut inner = block(0x02, &[1]);
    inner.extend(block(0x04, b"public"));
    inner.extend(block(operation, &pdu));
    block(0x30, &inner)
}

/// Operação do pedido `n` de uma sessão: `set` uma vez por sessão (8 de 112 pares, 7%), o resto alterna `get` e
/// `getnext` em partes quase iguais.
fn operation(n: usize) -> u8 {
    if n == 3 {
        OP_SET
    } else if n & 1 == 0 {
        OP_GET
    } else {
        OP_GETNEXT
    }
}

/// Oito sessões em que cada pedido tem uma resposta, na mesma ordem. Com `echo` a resposta repete o id do pedido; sem
/// ele a resposta leva um id sem relação, e só a ordem da sessão pareia.
fn flows(echo: bool) -> Vec<Flow> {
    let mut flows = Vec::new();
    for session in 0..SESSIONS {
        let (mut requests, mut responses) = (Vec::new(), Vec::new());
        for n in 0..PAIRS_PER_SESSION {
            let id = u16::try_from(session * 1000 + n * 37 + 11).expect("id");
            requests.push(message(operation(n), id, n + session));
            let answered = if echo { id } else { 0x7000 };
            responses.push(message(OP_RESPONSE, answered, n * 3 + session));
        }
        let requests: Vec<&[u8]> = requests.iter().map(Vec::as_slice).collect();
        let responses: Vec<&[u8]> = responses.iter().map(Vec::as_slice).collect();
        let id = SessionId(u64::try_from(session).expect("session"));
        flows.push(Flow::datagrams(id, Direction::ToDevice, &requests));
        flows.push(Flow::datagrams(id, Direction::FromDevice, &responses));
    }
    flows
}

fn analyse(echo: bool) -> TypeAnalysis {
    let flows = flows(echo);
    infer_types(&flows, &analyze(&flows))
}

/// Tipos de pedido ligados pela resposta (o principal e os de `also`) e a evidência da ligação.
fn linked_request_types(analysis: &TypeAnalysis) -> (Vec<String>, Vec<String>) {
    let response = analysis
        .types
        .iter()
        .find(|kind| kind.role == MessageRole::Response)
        .unwrap_or_else(|| panic!("sem tipo de resposta: {:?}", analysis.types));
    let link = response.responds_to.as_ref().expect("a resposta tem ligação");
    let mut linked = vec![link.request_type.clone()];
    linked.extend(link.also.iter().map(|also| also.request_type.clone()));
    (linked, link.evidence.clone())
}

#[test]
fn given_a_request_type_under_the_share_threshold_paired_by_order_when_linking_then_it_stays_out() {
    let analysis = analyse(false);

    let requests: Vec<_> = analysis
        .types
        .iter()
        .filter(|kind| kind.role == MessageRole::Request)
        .collect();
    assert_eq!(requests.len(), 3, "{:?}", analysis.types);
    let rare = requests
        .iter()
        .min_by_key(|kind| kind.messages.len())
        .expect("tipo raro");
    assert_eq!(rare.messages.len(), SESSIONS);
    let (linked, _) = linked_request_types(&analysis);
    assert_eq!(linked.len(), 2, "{linked:?}");
    assert!(!linked.contains(&rare.id), "{} ligado: {linked:?}", rare.id);
    for kind in requests.iter().filter(|kind| kind.id != rare.id) {
        assert!(linked.contains(&kind.id), "{} fora: {linked:?}", kind.id);
    }
}

#[test]
fn given_a_request_type_under_the_share_threshold_with_an_echoed_id_when_linking_then_it_enters() {
    let (linked, _) = linked_request_types(&analyse(true));

    assert_eq!(linked.len(), 3, "{linked:?}");
}

#[test]
fn given_the_echoed_id_when_linking_then_the_evidence_names_the_echoed_id() {
    let analysis = analyse(true);

    let (_, evidence) = linked_request_types(&analysis);
    assert!(
        evidence
            .iter()
            .any(|line| line.contains("answer 3 request types") && line.contains("the echoed id")),
        "{evidence:?}"
    );
}

#[test]
fn given_no_echoed_id_when_linking_then_the_evidence_names_the_session_order() {
    let analysis = analyse(false);

    let (linked, evidence) = linked_request_types(&analysis);
    assert_eq!(linked.len(), 2, "{linked:?}");
    assert!(
        evidence.iter().any(|line| line.contains("the session order pairs")),
        "{evidence:?}"
    );
}
