//! Valores de opcode que recebem resposta: nos tipos de pedido cujo opcode tem máscara, descobre quais valores do campo
//! inteiro (com os bits de flag) o dispositivo responde. Serve a protocolos em que as flags decidem se há resposta
//! (o QoS de uma publicação), sem criar um tipo por combinação de flags.

use std::collections::{BTreeMap, BTreeSet};

use camazotz_spec::{MessageRole, Spec, SpecError};

use crate::flow::Flow;
use crate::fsm::alternating_order;
use crate::message_types::{InferredType, TypeAnalysis};
use crate::opcode::OpcodeField;

/// Fração mínima (1/N) das mensagens do tipo de pedido que um tipo de resposta precisa cobrir para valer como resposta:
/// o aviso espontâneo aparece depois de poucos pedidos, a confirmação depois de uma parte grande deles.
const MIN_COVERAGE_DIVISOR: usize = 3;

/// O tipo de resposta está ligado a um pedido na especificação (o vínculo de `TypeAnalysis` ainda não tem os de
/// opcode) e cobre pelo menos 1/3 das mensagens desse tipo de pedido.
fn answers_often(spec: &Spec, types: &TypeAnalysis, kind: &InferredType) -> bool {
    let Some(request_id) = spec
        .messages
        .iter()
        .find(|message| message.id == kind.id)
        .and_then(|message| message.responds_to.as_ref())
    else {
        return false;
    };
    let requests = types
        .types
        .iter()
        .find(|other| &other.id == request_id)
        .map_or(0, |other| other.messages.len());
    kind.messages.len() * MIN_COVERAGE_DIVISOR >= requests
}

/// Mensagens de pedido que ganham resposta: o dispositivo fala depois do pedido e antes do pedido seguinte da mesma
/// sessão. O pareamento por id cobre só parte dos casos (o mqtt só tem id no PUBLISH com QoS), então vale a janela
/// entre pedidos na ordem real de chegada, que não depende de campo nenhum.
///
/// Só conta como resposta a mensagem de um tipo de resposta ligado a algum pedido: o aviso espontâneo que o
/// dispositivo manda depois de uma publicação sem confirmação não a torna respondida. Uma resposta fecha o pedido
/// pendente, e as mensagens seguintes (de qualquer tipo) já não o atribuem a ninguém.
fn answered_requests(spec: &Spec, types: &TypeAnalysis, order: &[usize]) -> BTreeSet<usize> {
    let mut is_request = BTreeSet::new();
    let mut is_response = BTreeSet::new();
    for kind in &types.types {
        match kind.role {
            MessageRole::Request => is_request.extend(kind.messages.iter().copied()),
            MessageRole::Response if answers_often(spec, types, kind) => {
                is_response.extend(kind.messages.iter().copied())
            }
            MessageRole::Response => {}
        }
    }
    let mut answered = BTreeSet::new();
    let mut pending: BTreeMap<_, usize> = BTreeMap::new();
    for &message in order {
        let session = types.messages[message].session;
        if is_request.contains(&message) {
            pending.insert(session, message);
        } else if is_response.contains(&message)
            && let Some(request) = pending.remove(&session)
        {
            answered.insert(request);
        }
    }
    answered
}

/// Preenche `answered_opcodes` nos tipos de pedido com opcode de máscara quando alguns valores do campo inteiro são
/// respondidos e outros não. `arrival` é a ordem de chegada da captura; sem ela vale a de alternância.
pub fn with_answered_opcodes(
    mut spec: Spec,
    flows: &[Flow],
    types: &TypeAnalysis,
    arrival: Option<&[usize]>,
) -> Result<Spec, SpecError> {
    let order: Vec<usize> = arrival.map_or_else(|| alternating_order(types), <[usize]>::to_vec);
    let answered = answered_requests(&spec, types, &order);
    for kind in types.types.iter().filter(|kind| kind.role == MessageRole::Request) {
        let Some(opcode) = kind.opcode.filter(|opcode| opcode.field.mask.is_some()) else {
            continue;
        };
        let whole = OpcodeField {
            mask: None,
            ..opcode.field
        };
        let mut seen: BTreeMap<u64, (usize, usize)> = BTreeMap::new();
        for &message in &kind.messages {
            let reference = &types.messages[message];
            let Some(raw) = whole.read(&flows[reference.flow].data[reference.range.clone()]) else {
                continue;
            };
            let entry = seen.entry(raw).or_default();
            entry.0 += 1;
            entry.1 += usize::from(answered.contains(&message));
        }
        let replied: Vec<u64> = seen
            .iter()
            .filter(|(_, (total, replied))| replied * 2 > *total)
            .map(|(raw, _)| *raw)
            .collect();
        if replied.is_empty() || replied.len() == seen.len() {
            continue;
        }
        if let Some(target) = spec.messages.iter_mut().find(|message| message.id == kind.id) {
            target.answered_opcodes = replied;
        }
    }
    spec.validate()?;
    Ok(spec)
}
