//! Chave de tipo por nó TLV: quando vários tipos de pedido dividem a tag externa e nenhum tem assinatura própria, procura
//! nos filhos diretos do bloco externo (segundo nível) a tag, ou o valor curto de uma folha, que separa cada tipo dos
//! outros do grupo e a registra em `tlv_keys`.

use std::collections::BTreeMap;

use camazotz_spec::{
    BodyKey, MessageRole, MessageType, Spec, SpecError, StructureShape, TlvTypeKey, first_body_element, walk_blocks,
};

use crate::flow::Flow;
use crate::message_types::TypeAnalysis;

/// Fração mínima das mensagens do tipo que carregam o candidato.
const MIN_COVERAGE: f32 = 0.9;

/// Fração máxima das mensagens dos outros tipos do grupo que podem carregar o mesmo candidato.
const MAX_LEAKAGE: f32 = 0.1;

/// Maior valor de folha (em bytes) que serve de chave: valor longo é conteúdo, não tipo.
const MAX_KEY_VALUE: usize = 8;

/// Um candidato a chave: o caminho e, se a tag não basta, o valor da folha.
type Candidate = (String, Option<String>);

/// Bytes de uma mensagem do tipo, a partir dos fluxos.
fn message_bytes<'a>(flows: &'a [Flow], types: &TypeAnalysis, message: usize) -> &'a [u8] {
    let reference = &types.messages[message];
    &flows[reference.flow].data[reference.range.clone()]
}

/// Um tipo do grupo: o id e, por mensagem, os candidatos a chave.
type Member = (String, Vec<Vec<Candidate>>);

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Os candidatos de uma mensagem: cada filho direto do bloco externo (presença) e, nas folhas curtas, o valor.
fn candidates_of(shape: (camazotz_spec::TagForm, camazotz_spec::LengthForm), region: &[u8]) -> Vec<Candidate> {
    let blocks = walk_blocks(shape.0, shape.1, region, &|path| path.matches('/').count() < 2);
    let mut out = Vec::new();
    for block in blocks.iter().filter(|block| block.path.matches('/').count() == 2) {
        out.push((block.path.clone(), None));
        let value = &region[block.value.clone()];
        if !value.is_empty() && value.len() <= MAX_KEY_VALUE {
            out.push((block.path.clone(), Some(hex(value))));
        }
    }
    out.sort();
    out.dedup();
    out
}

/// A tag externa (primeiro passo) da estrutura de um tipo, quando a árvore tem um único bloco no primeiro nível.
fn outer_step(nodes: &[camazotz_spec::StructureNode]) -> Option<String> {
    let mut outer = nodes
        .iter()
        .filter(|node| node.constructed && node.path.matches('/').count() == 1)
        .map(|node| node.path.clone());
    let first = outer.next()?;
    outer.next().is_none().then_some(first)
}

/// A subchave de cada tipo de pedido que divide a chave textual com outro: o elemento do corpo das mensagens dele. A
/// lista é refeita a cada chamada.
fn body_keys(spec: &Spec, flows: &[Flow], types: &TypeAnalysis) -> Vec<BodyKey> {
    let requests = || types.types.iter().filter(|kind| kind.role == MessageRole::Request);
    requests()
        .filter(|kind| {
            kind.type_key.is_some()
                && requests().any(|other| other.id != kind.id && other.type_key == kind.type_key)
                && spec.messages.iter().any(|message| message.id == kind.id)
        })
        .filter_map(|kind| {
            let first = *kind.messages.first()?;
            Some(BodyKey {
                message: kind.id.clone(),
                element: first_body_element(message_bytes(flows, types, first))?.to_owned(),
            })
        })
        .collect()
}

/// Acrescenta `body_keys` aos tipos de pedido de mesma chave textual e `tlv_keys` quando um grupo de tipos de pedido com a mesma tag externa tem, para cada tipo, um nó de
/// segundo nível que o separa dos outros. Tudo ou nada por grupo: sem chave para algum tipo, nenhum do grupo a recebe
/// e a especificação sai igual.
pub fn with_tlv_keys(mut spec: Spec, flows: &[Flow], types: &TypeAnalysis) -> Result<Spec, SpecError> {
    spec.body_keys = body_keys(&spec, flows, types);
    let bytes = |message: usize| message_bytes(flows, types, message);
    // Grupos: (direção, tag externa) -> tipos com estrutura TLV.
    let mut groups: BTreeMap<(String, String), Vec<Member>> = BTreeMap::new();
    for kind in types.types.iter().filter(|kind| kind.role == MessageRole::Request) {
        let Some(message) = spec.messages.iter().find(|message| message.id == kind.id) else {
            continue;
        };
        let Some(structure) = spec.structures.iter().find(|structure| structure.message == kind.id) else {
            continue;
        };
        let StructureShape::Tlv { tag, length, nodes, .. } = &structure.shape else {
            continue;
        };
        let (Some(outer), Some(field)) = (outer_step(nodes), message.fields.get(structure.field)) else {
            continue;
        };
        let per_message: Vec<Vec<Candidate>> = kind
            .messages
            .iter()
            .filter_map(|index| bytes(*index).get(field.offset..))
            .map(|region| candidates_of((*tag, *length), region))
            .collect();
        groups
            .entry((format!("{:?}", kind.direction), outer))
            .or_default()
            .push((kind.id.clone(), per_message));
    }
    for members in groups.values().filter(|members| members.len() >= 2) {
        let Some(keys) = keys_of(members) else {
            continue;
        };
        let mut candidate = spec.clone();
        candidate.tlv_keys.extend(keys);
        if candidate.validate().is_ok() && confirmed(&candidate, flows, types) {
            spec = candidate;
        }
    }
    for key in shared_response_keys(&spec) {
        let mut candidate = spec.clone();
        candidate.tlv_keys.push(key);
        if candidate.validate().is_ok() && confirmed(&candidate, flows, types) {
            spec = candidate;
        }
    }
    Ok(spec)
}

/// A resposta comum a vários tipos de pedido não tem opcode (a tag externa abre toda mensagem e a de segundo nível não
/// está num deslocamento fixo): o nó de segundo nível, o único dela, é o que a reconhece. Outra resposta com o mesmo nó
/// seria capturada pela chave, então nesse caso ninguém a recebe.
fn shared_response_keys(spec: &Spec) -> Vec<TlvTypeKey> {
    let second_level = |id: &str| -> Vec<&str> {
        let structure = spec.structures.iter().find(|structure| structure.message == id);
        let Some(StructureShape::Tlv { nodes, .. }) = structure.map(|structure| &structure.shape) else {
            return Vec::new();
        };
        nodes
            .iter()
            .filter(|node| node.constructed && node.path.matches('/').count() == 2)
            .map(|node| node.path.as_str())
            .collect()
    };
    let responses: Vec<(&MessageType, Vec<&str>)> = spec
        .messages
        .iter()
        .filter(|message| message.role == MessageRole::Response)
        .map(|message| (message, second_level(&message.id)))
        .collect();
    responses
        .iter()
        .filter(|(message, _)| !message.responds_to_also.is_empty() && message.opcode.is_none())
        .filter_map(|(message, paths)| {
            let [path] = paths.as_slice() else {
                return None;
            };
            let exclusive = responses
                .iter()
                .all(|(other, found)| other.id == message.id || !found.contains(path));
            exclusive.then(|| TlvTypeKey {
                message: message.id.clone(),
                path: (*path).to_owned(),
                value: None,
            })
        })
        .collect()
}

/// Para cada tipo do grupo, o candidato que ele carrega quase sempre e os outros quase nunca; `None` se algum tipo
/// não tem um (ou se dois tipos ficam com a mesma chave).
fn keys_of(members: &[Member]) -> Option<Vec<TlvTypeKey>> {
    let share = |messages: &[Vec<Candidate>], candidate: &Candidate| -> f32 {
        if messages.is_empty() {
            return 0.0;
        }
        messages.iter().filter(|found| found.contains(candidate)).count() as f32 / messages.len() as f32
    };
    let mut keys: Vec<TlvTypeKey> = Vec::new();
    for (position, (id, messages)) in members.iter().enumerate() {
        let others: Vec<Vec<Candidate>> = members
            .iter()
            .enumerate()
            .filter(|(other, _)| *other != position)
            .flat_map(|(_, (_, found))| found.iter().cloned())
            .collect();
        let best = messages
            .iter()
            .flatten()
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .filter(|candidate| share(messages, candidate) >= MIN_COVERAGE && share(&others, candidate) <= MAX_LEAKAGE)
            // A tag sozinha vence o valor; entre iguais, o caminho mais cedo.
            .min_by_key(|candidate| candidate.1.is_some())?;
        keys.push(TlvTypeKey {
            message: id.clone(),
            path: best.0.clone(),
            value: best.1.clone(),
        });
    }
    let distinct = keys
        .iter()
        .map(|key| (&key.path, &key.value))
        .collect::<std::collections::BTreeSet<_>>()
        .len();
    (distinct == keys.len()).then_some(keys)
}

/// A conferência feita como o simulador a fará: cada mensagem gravada de um tipo com chave cai nesse tipo (a primeira
/// chave que vale, na ordem da especificação, é a do próprio tipo), para a maior parte delas.
fn confirmed(spec: &Spec, flows: &[Flow], types: &TypeAnalysis) -> bool {
    let keyed: Vec<usize> = (0..spec.messages.len())
        .filter(|index| spec.tlv_key_of(*index).is_some())
        .collect();
    types.types.iter().all(|kind| {
        let Some(index) = spec.messages.iter().position(|message| message.id == kind.id) else {
            return true;
        };
        if spec.tlv_key_of(index).is_none() || kind.messages.is_empty() {
            return true;
        }
        let own = kind
            .messages
            .iter()
            .filter(|message| {
                let bytes = message_bytes(flows, types, **message);
                keyed
                    .iter()
                    .find(|other| spec.tlv_key_holds(**other, bytes) == Some(true))
                    == Some(&index)
            })
            .count();
        own as f32 >= MIN_COVERAGE * kind.messages.len() as f32
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use camazotz_spec::{LengthForm, TagForm, read_leaf};

    const SHAPE: (TagForm, LengthForm) = (
        TagForm::Fixed {
            width: 1,
            endianness: None,
        },
        LengthForm::ShortLong,
    );

    fn envelope(operation: u8) -> Vec<u8> {
        let inner = [0x02, 0x01, 0x01, operation, 0x01, 0x07];
        let mut message = vec![0x30, inner.len() as u8];
        message.extend_from_slice(&inner);
        message
    }

    #[test]
    fn given_an_envelope_when_listing_candidates_then_each_direct_child_is_one() {
        let found = candidates_of(SHAPE, &envelope(0xa0));
        assert!(found.contains(&("/30/a0".to_string(), None)));
        assert!(found.contains(&("/30/02".to_string(), Some("01".to_string()))));
    }

    #[test]
    fn given_types_split_by_one_child_when_choosing_then_each_gets_its_own_tag() {
        let group = |operation: u8| vec![candidates_of(SHAPE, &envelope(operation)); 5];
        let members = vec![("a".to_string(), group(0xa0)), ("b".to_string(), group(0xa1))];
        let keys = keys_of(&members).expect("keys");
        assert_eq!(
            keys.iter().map(|key| key.path.as_str()).collect::<Vec<_>>(),
            ["/30/a0", "/30/a1"]
        );
        assert!(keys.iter().all(|key| key.value.is_none()));
    }

    #[test]
    fn given_types_with_identical_children_when_choosing_then_there_is_no_key() {
        let group = vec![candidates_of(SHAPE, &envelope(0xa0)); 5];
        let members = vec![("a".to_string(), group.clone()), ("b".to_string(), group)];
        assert!(keys_of(&members).is_none());
    }

    #[test]
    fn given_a_leaf_value_that_differs_when_choosing_then_the_value_is_the_key() {
        let envelope = |value: u8| vec![0x30, 0x03, 0x02, 0x01, value];
        let group = |value: u8| vec![candidates_of(SHAPE, &envelope(value)); 5];
        let members = vec![("a".to_string(), group(1)), ("b".to_string(), group(2))];
        let keys = keys_of(&members).expect("keys");
        assert_eq!(keys[0].value.as_deref(), Some("01"));
        assert_eq!(keys[1].value.as_deref(), Some("02"));
        assert!(read_leaf(SHAPE.0, SHAPE.1, &envelope(1), "/30/02").is_some());
    }
}
