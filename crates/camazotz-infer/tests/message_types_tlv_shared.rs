//! Respostas TLV que dividem a tag externa e a de segundo nível: são um tipo só, ligado aos pedidos pelo id ecoado.

use camazotz_capture::{Direction, SessionId};
use camazotz_infer::{Flow, InferredType, PairingMethod, TypeAnalysis, analyze, infer_types};
use camazotz_spec::MessageRole;

const REQUEST_TAGS: [u8; 3] = [0xa0, 0xa1, 0xa3];
const RESPONSE_TAG: u8 = 0xa2;

/// Bloco TLV com tag de um byte e comprimento curto ou `0x81`.
fn block(tag: u8, content: &[u8]) -> Vec<u8> {
    let length = u8::try_from(content.len()).expect("test blocks stay below 256 bytes");
    let mut out = vec![tag];
    if length >= 0x80 {
        out.push(0x81);
    }
    out.push(length);
    out.extend_from_slice(content);
    out
}

/// `30 { <operação> { 02 04 <id>  04 <texto> } }`.
fn message(operation: u8, id: u32, body: usize) -> Vec<u8> {
    let mut inner = block(0x02, &id.to_be_bytes());
    inner.extend(block(0x04, &vec![b'x'; body]));
    block(0x30, &block(operation, &inner))
}

fn ident(index: usize) -> u32 {
    // Espalha os bytes: nenhum deles fica constante por acaso além do primeiro.
    0x1000_0000 + u32::try_from(index).expect("small index") * 0x0102_0407
}

/// `count` pares; o corpo das respostas passa de 127 bytes em parte delas (comprimento longo, o que desloca o id) e
/// elas voltam em ordem inversa.
fn exchange(count: usize) -> Vec<Flow> {
    let requests: Vec<Vec<u8>> = (0..count)
        .map(|i| message(REQUEST_TAGS[i % 3], ident(i), 3 + i % 3))
        .collect();
    let responses: Vec<Vec<u8>> = (0..count)
        .rev()
        .map(|i| message(RESPONSE_TAG, ident(i), if i % 2 == 0 { 10 } else { 140 }))
        .collect();
    let requests: Vec<&[u8]> = requests.iter().map(Vec::as_slice).collect();
    let responses: Vec<&[u8]> = responses.iter().map(Vec::as_slice).collect();
    vec![
        Flow::datagrams(SessionId(0), Direction::ToDevice, &requests),
        Flow::datagrams(SessionId(0), Direction::FromDevice, &responses),
    ]
}

fn analyse(flows: &[Flow]) -> TypeAnalysis {
    infer_types(flows, &analyze(flows))
}

fn responses(analysis: &TypeAnalysis) -> Vec<&InferredType> {
    analysis
        .types
        .iter()
        .filter(|kind| kind.role == MessageRole::Response)
        .collect()
}

#[test]
fn given_a_shared_response_tag_when_pairing_then_the_id_is_followed_inside_the_blocks() {
    let analysis = analyse(&exchange(30));
    let method = analysis.pairing.expect("pairing").method;
    match method {
        // Segundo nível (filho 0 do bloco externo) e o primeiro filho dele.
        PairingMethod::NodeEcho { steps } => assert_eq!(steps.as_slice(), [0, 0]),
        other => panic!("expected an echo inside a block, got {other:?}"),
    }
}

#[test]
fn given_a_shared_response_tag_when_inferring_then_one_response_type_has_no_opcode() {
    let analysis = analyse(&exchange(30));
    let responses = responses(&analysis);
    assert_eq!(responses.len(), 1, "{responses:?}");
    assert_eq!(responses[0].messages.len(), 30);
    assert_eq!(responses[0].opcode, None);
}

#[test]
fn given_responses_out_of_order_when_linking_then_every_request_type_gets_its_own_pairs() {
    let analysis = analyse(&exchange(30));
    let link = responses(&analysis)[0].responds_to.clone().expect("responds_to");
    let links: Vec<(&str, &[(usize, usize)])> = link.links().collect();
    assert_eq!(links.len(), REQUEST_TAGS.len(), "{links:?}");
    let bytes = |index: usize| {
        let flows = exchange(30);
        let at = &analysis.messages[index];
        flows[at.flow].data[at.range.clone()].to_vec()
    };
    for (_, pairs) in links {
        assert_eq!(pairs.len(), 10);
        for (request, response) in pairs {
            // O id fica logo depois dos dois cabeçalhos, o do bloco externo e o da operação.
            let id_of = |message: Vec<u8>| {
                let at = message
                    .windows(2)
                    .position(|pair| pair == [0x02, 0x04])
                    .expect("id block");
                message[at + 2..at + 6].to_vec()
            };
            assert_eq!(id_of(bytes(*request)), id_of(bytes(*response)));
        }
    }
}

#[test]
fn given_fewer_responses_than_the_minimum_when_inferring_then_no_shared_type_is_forced() {
    let analysis = analyse(&exchange(3));
    assert!(
        responses(&analysis)
            .iter()
            .all(|kind| !kind.evidence.iter().any(|line| line.contains("second-level tag"))),
        "{:?}",
        analysis.types
    );
}
