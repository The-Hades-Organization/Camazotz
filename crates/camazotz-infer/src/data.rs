//! Dados com estado: classifica os tipos de mensagem em leitura e escrita e liga cada campo escrito ao campo da
//! leitura que o reflete (`rw_link`), com confiança e evidência por ligação.

use std::collections::BTreeMap;

use camazotz_spec::{AccessKind, Confidence, DataAccess, DataLink, DataModel, Spec, SpecError};

use crate::flow::Flow;
use crate::framing::confidence_from_count;
use crate::fsm::alternating_order;
use crate::message_types::TypeAnalysis;
use crate::rw_link::{Hits, find_links};

/// Mínimo de vezes em que a leitura mostrou o valor escrito para a ligação valer.
const MIN_HITS: usize = 2;

/// Mínimo de valores escritos diferentes: um valor só pode ser coincidência com uma constante da leitura.
const MIN_DISTINCT_VALUES: usize = 2;

/// Quantas mensagens de evidência cada ligação guarda.
const MAX_EVIDENCE: usize = 32;

const CONFIDENCE_SCALE: f64 = 10_000.0;

/// Acrescenta à especificação a seção `data`. `arrival` é a ordem de chegada da captura, quando ela a dá; sem ela, a
/// ordem entre os sentidos é a de alternância. Spec sem escrita refletida numa leitura sai igual.
pub fn with_data(
    mut spec: Spec,
    flows: &[Flow],
    types: &TypeAnalysis,
    arrival: Option<&[usize]>,
) -> Result<Spec, SpecError> {
    let order: Vec<usize> = arrival.map_or_else(|| alternating_order(types), <[usize]>::to_vec);
    let found = find_links(&spec, flows, types, &order);

    let mut writes_of_type: BTreeMap<&str, usize> = BTreeMap::new();
    for kind in &types.types {
        writes_of_type.insert(kind.id.as_str(), kind.messages.len());
    }
    let mut links = Vec::new();
    for ((write, read), hits) in found {
        if hits.pairs.len() < MIN_HITS || hits.values.len() < MIN_DISTINCT_VALUES {
            continue;
        }
        let total = writes_of_type
            .get(write.message.as_str())
            .copied()
            .unwrap_or(hits.pairs.len());
        links.push(DataLink {
            confidence: confidence_of(&hits, total)?,
            evidence: evidence_of(&hits),
            write,
            read,
        });
    }
    if links.is_empty() {
        return Ok(spec);
    }
    let access = classify(types, &links)?;
    spec.data = Some(DataModel { access, links });
    spec.validate()?;
    Ok(spec)
}

/// Parcela das escritas do tipo que a leitura refletiu, pesada pelo número de ocorrências.
fn confidence_of(hits: &Hits, writes: usize) -> Result<Confidence, SpecError> {
    let share = hits.pairs.len() as f64 / writes.max(1) as f64;
    let value = f64::from(confidence_from_count(hits.pairs.len())) * share.min(1.0);
    let rounded = (value * CONFIDENCE_SCALE).round() / CONFIDENCE_SCALE;
    Confidence::new(rounded.clamp(0.0, 1.0)).map_err(SpecError::Invalid)
}

fn evidence_of(hits: &Hits) -> Vec<usize> {
    let mut evidence: Vec<usize> = hits.pairs.iter().flat_map(|(write, read)| [*write, *read]).collect();
    evidence.sort_unstable();
    evidence.dedup();
    evidence.truncate(MAX_EVIDENCE);
    evidence
}

/// Escrita: o pedido de uma ligação. Leitura: a resposta de uma ligação e o pedido que a provoca (a leitura pede, a
/// resposta traz os valores). Um tipo que escreve não é marcado como leitura.
fn classify(types: &TypeAnalysis, links: &[DataLink]) -> Result<Vec<DataAccess>, SpecError> {
    let mut access: BTreeMap<(String, bool), (f64, Vec<usize>)> = BTreeMap::new();
    let mut note = |message: &str, write: bool, link: &DataLink| {
        let entry = access.entry((message.to_string(), write)).or_default();
        entry.0 = entry.0.max(link.confidence.get());
        entry.1.extend(link.evidence.iter().copied());
    };
    for link in links {
        note(&link.write.message, true, link);
        note(&link.read.message, false, link);
        let asked_by = types
            .types
            .iter()
            .find(|kind| kind.id == link.read.message)
            .and_then(|kind| kind.responds_to.as_ref())
            .map(|pairing| pairing.request_type.as_str());
        if let Some(request) = asked_by {
            note(request, false, link);
        }
    }
    let writers: Vec<&str> = links.iter().map(|link| link.write.message.as_str()).collect();
    let mut result = Vec::new();
    for ((message, write), (confidence, mut evidence)) in access {
        if !write && writers.contains(&message.as_str()) {
            continue;
        }
        evidence.sort_unstable();
        evidence.dedup();
        evidence.truncate(MAX_EVIDENCE);
        result.push(DataAccess {
            message,
            kind: if write { AccessKind::Write } else { AccessKind::Read },
            confidence: Confidence::new(confidence.clamp(0.0, 1.0)).map_err(SpecError::Invalid)?,
            evidence,
        });
    }
    Ok(result)
}
