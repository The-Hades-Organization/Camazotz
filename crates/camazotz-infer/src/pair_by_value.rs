//! Pareamento por valor repetido, para a resposta que a etapa de tipos não ligou a nenhum pedido: o id que vem depois
//! de um texto de largura variável não tem posição fixa na mensagem, e só os campos já divididos o mostram.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use camazotz_capture::{Direction, SessionId};
use camazotz_spec::MessageRole;

use crate::detect::{MAX_NUMERIC_WIDTH, field_slice};
use crate::fields::{FieldAnalysis, FieldLength, TypeFields};
use crate::flow::Flow;
use crate::framing::confidence_from_count;
use crate::message_types::{InferredType, Pairing, TypeAnalysis};

/// Menor campo comparado: um byte repete valores demais.
const MIN_WIDTH: usize = 2;

/// Fração mínima das respostas que precisam achar o seu pedido.
const MIN_MATCH_SHARE: f32 = 0.9;

/// Valores distintos mínimos entre os pares.
const MIN_DISTINCT: usize = 4;

/// Os tipos de resposta ligados por valor, cada um com o seu pareamento.
pub(crate) fn pair_by_value(flows: &[Flow], types: &TypeAnalysis, fields: &FieldAnalysis) -> BTreeMap<String, Pairing> {
    let kind_of = |id: &str| types.types.iter().find(|kind| kind.id == id);
    let unpaired = fields.types.iter().filter_map(|response| {
        let kind = kind_of(&response.type_id)?;
        let eligible =
            kind.direction == Direction::FromDevice && kind.role == MessageRole::Response && kind.responds_to.is_none();
        eligible.then_some(response)
    });
    unpaired
        .filter_map(|response| {
            let best = fields
                .types
                .iter()
                .filter_map(|request| Some((kind_of(&request.type_id)?, request)))
                .filter(|(kind, _)| kind.direction == Direction::ToDevice)
                .filter_map(|(kind, request)| pairing_of(flows, types, kind, request, response))
                // Em empate de pares, o primeiro tipo de pedido.
                .reduce(|kept, next| {
                    if next.pairs.len() > kept.pairs.len() {
                        next
                    } else {
                        kept
                    }
                })?;
            Some((response.type_id.clone(), best))
        })
        .collect()
}

/// Os pares (pedido, resposta) que um campo do pedido e um da resposta sustentam.
struct Link {
    pairs: Vec<(usize, usize)>,
    source: usize,
    target: usize,
}

/// O melhor par de campos entre os dois tipos: um campo do pedido depois de um texto de largura variável e um da
/// resposta, da mesma largura, em que o valor da resposta aponta um único pedido anterior da sessão.
fn pairing_of(
    flows: &[Flow],
    types: &TypeAnalysis,
    request_kind: &InferredType,
    request: &TypeFields,
    response: &TypeFields,
) -> Option<Pairing> {
    let text = request.fields.iter().position(|field| field.width_from.is_some())?;
    let mut best: Option<Link> = None;
    for (source, request_field) in request.fields.iter().enumerate().skip(text + 1) {
        if request_field.length != FieldLength::Fixed || !(MIN_WIDTH..=MAX_NUMERIC_WIDTH).contains(&request_field.width)
        {
            continue;
        }
        let mut sent: HashMap<(SessionId, &[u8]), Vec<usize>> = HashMap::new();
        for message in &request.members {
            if let Some(value) = field_slice(flows, types, request, *message, source) {
                let session = types.messages[*message].session;
                sent.entry((session, value)).or_default().push(*message);
            }
        }
        for (target, response_field) in response.fields.iter().enumerate() {
            if response_field.length != FieldLength::Fixed || response_field.width != request_field.width {
                continue;
            }
            let mut pairs = Vec::new();
            let mut distinct = BTreeSet::new();
            for message in &response.members {
                let Some(value) = field_slice(flows, types, response, *message, target) else {
                    continue;
                };
                let Some([only]) = sent.get(&(types.messages[*message].session, value)).map(Vec::as_slice) else {
                    continue;
                };
                if only < message {
                    pairs.push((*only, *message));
                    distinct.insert(value);
                }
            }
            let enough =
                pairs.len() as f32 >= MIN_MATCH_SHARE * response.members.len() as f32 && distinct.len() >= MIN_DISTINCT;
            if enough && best.as_ref().is_none_or(|kept| pairs.len() > kept.pairs.len()) {
                best = Some(Link { pairs, source, target });
            }
        }
    }
    let Link { pairs, source, target } = best?;
    Some(Pairing {
        request_type: request_kind.id.clone(),
        confidence: confidence_from_count(pairs.len()),
        evidence: vec![format!(
            "field {target} repeats request field {source} of one earlier message in {} of {} message(s)",
            pairs.len(),
            response.members.len()
        )],
        pairs,
        also: Vec::new(),
    })
}
