//! Campos seletores: por tipo de pedido, os campos (token de cabeçalho, campo binário ou caminho do corpo JSON) cujo
//! valor determina a forma da resposta. A prova é a dependência funcional observada nas trocas pareadas: pedidos do
//! mesmo tipo com o mesmo valor no campo recebem respostas de mesma assinatura. Um campo ecoado pode ser seletor (o
//! caminho do recurso é copiado para a resposta e ao mesmo tempo escolhe o corpo).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use camazotz_spec::{
    Confidence, EchoRule, FieldRule, JsonClass, JsonType, MessageBody, MessageType, Selector, SelectorSource,
    SemanticClass, Spec, SpecError, TypeSelectors, scan_json_prefix,
};

use crate::flow::Flow;
use crate::framing::confidence_from_count;
use crate::message_types::TypeAnalysis;

/// Mínimo de trocas pareadas do tipo para procurar seletor.
const MIN_EXCHANGES: usize = 6;

/// Mínimo de trocas em grupos de valor repetido: só um valor que se repete prova a dependência.
const MIN_REPEATED: usize = 4;

/// Parcela mínima das trocas que cai em grupos de valor repetido.
const MIN_COVERAGE: f64 = 0.30;

/// Parcela mínima, dentro dos grupos repetidos, que concorda com a assinatura majoritária do grupo.
const MIN_PURITY: f64 = 0.9;

/// Teto da assinatura mais comum no tipo inteiro: acima disso a resposta quase não varia e não há o que selecionar.
const MAX_BASELINE: f64 = 0.8;

/// Tamanho mínimo de um valor da resposta para valer como cópia de um campo do pedido (1 byte coincide à toa).
const MIN_COPY_LEN: usize = 2;

/// Teto de trocas examinadas por tipo (a captura vem de fora).
const MAX_EXCHANGES: usize = 20_000;

/// Quantos candidatos entram na busca de pares quando nenhum campo sozinho basta.
const MAX_PAIR_CANDIDATES: usize = 12;

const MAX_EVIDENCE: usize = 32;

const CONFIDENCE_SCALE: f64 = 10_000.0;

/// Acrescenta à especificação a seção `selectors`. Spec sem dependência observada sai igual.
pub fn with_selectors(mut spec: Spec, flows: &[Flow], types: &TypeAnalysis) -> Result<Spec, SpecError> {
    let mut found = Vec::new();
    for (request_id, responses) in responses_by_request(types) {
        let Some(group) = Group::collect(&spec, flows, types, request_id, &responses) else {
            continue;
        };
        if let Some(entry) = group.find_selectors()? {
            found.push(entry);
        }
    }
    if found.is_empty() {
        return Ok(spec);
    }
    spec.selectors = found;
    spec.validate()?;
    Ok(spec)
}

/// Os tipos de resposta (posição em `types.types`) agrupados pelo `id` do tipo de pedido que respondem.
fn responses_by_request(types: &TypeAnalysis) -> BTreeMap<&str, Vec<usize>> {
    let mut grouped: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (position, kind) in types.types.iter().enumerate() {
        if let Some(pairing) = &kind.responds_to {
            for (request_type, _) in pairing.links() {
                grouped.entry(request_type).or_default().push(position);
            }
        }
    }
    grouped
}

/// Uma troca pareada: o índice do pedido na captura, os bytes dele e a assinatura da resposta.
struct Exchange<'a> {
    request: usize,
    bytes: &'a [u8],
    signature: Vec<u8>,
}

/// Onde o valor de um candidato mora e o valor dele em cada troca (`None` quando o pedido não traz o campo).
struct Candidate {
    source: SelectorSource,
    values: Vec<Option<Vec<u8>>>,
}

/// Quão bem um candidato explica as respostas.
struct Fit {
    purity: f64,
    coverage: f64,
    distinct: usize,
    /// Posições (em `Group::exchanges`) das trocas cujo valor se repete.
    repeated: Vec<usize>,
}

/// As trocas de um tipo de pedido e o que se precisa dele para ler os valores.
struct Group<'a> {
    id: &'a str,
    request: &'a MessageType,
    body: Option<&'a MessageBody>,
    exchanges: Vec<Exchange<'a>>,
    echoed_fields: BTreeSet<usize>,
    echoed_paths: BTreeSet<&'a str>,
}

impl<'a> Group<'a> {
    fn collect(
        spec: &'a Spec,
        flows: &'a [Flow],
        types: &'a TypeAnalysis,
        id: &'a str,
        responses: &[usize],
    ) -> Option<Self> {
        let request = spec.messages.iter().find(|message| message.id == id)?;
        let body = spec.bodies.iter().find(|body| body.message == id);
        let mut group = Self {
            id,
            request,
            body,
            exchanges: Vec::new(),
            echoed_fields: BTreeSet::new(),
            echoed_paths: BTreeSet::new(),
        };
        for position in responses {
            let kind = &types.types[*position];
            let response = spec.messages.iter().find(|message| message.id == kind.id)?;
            let response_body = spec.bodies.iter().find(|body| body.message == kind.id);
            group.note_echoes(response, response_body);
            let mut replies = Vec::new();
            // Só os pares deste tipo de pedido: uma resposta de vários pedidos entra em cada grupo com os próprios.
            let pairs = kind
                .responds_to
                .as_ref()?
                .links()
                .find(|(request_type, _)| *request_type == id)?
                .1;
            for (request_index, response_index) in pairs {
                if group.exchanges.len() + replies.len() >= MAX_EXCHANGES {
                    break;
                }
                let (Some(bytes), Some(reply)) = (
                    message_bytes(flows, types, *request_index),
                    message_bytes(flows, types, *response_index),
                ) else {
                    continue;
                };
                replies.push((
                    *request_index,
                    bytes,
                    signature_parts(response, response_body, reply, &request_values(group.request, bytes)),
                ));
            }
            let noisy = noisy_parts(&replies);
            for (request, bytes, parts) in replies {
                group.exchanges.push(Exchange {
                    request,
                    bytes,
                    signature: join_signature(response, &parts, &noisy),
                });
            }
        }
        (group.exchanges.len() >= MIN_EXCHANGES).then_some(group)
    }

    /// Guarda os campos do pedido que a resposta copia.
    fn note_echoes(&mut self, response: &'a MessageType, body: Option<&'a MessageBody>) {
        for field in &response.fields {
            if let Some(FieldRule::Echo(EchoRule { request_field })) = field.rule {
                self.echoed_fields.insert(request_field);
            }
        }
        for field in body.iter().flat_map(|body| body.schema.json_fields()) {
            if let JsonClass::Echo { request_path } = &field.semantics {
                self.echoed_paths.insert(request_path.as_str());
            }
        }
    }

    fn find_selectors(&self) -> Result<Option<TypeSelectors>, SpecError> {
        let candidates = self.candidates();
        let singles = candidates
            .iter()
            .filter_map(|candidate| evaluate(&candidate.values, &self.exchanges).map(|fit| (vec![candidate], fit)));
        let best = best_fit(singles).or_else(|| best_fit(self.pairs(&candidates)));
        let Some((parts, fit)) = best else {
            return Ok(None);
        };
        let repeated = fit.repeated.len();
        let confidence = f64::from(confidence_from_count(repeated)) * fit.purity;
        let rounded = (confidence * CONFIDENCE_SCALE).round() / CONFIDENCE_SCALE;
        let confidence = Confidence::new(rounded.clamp(0.0, 1.0)).map_err(SpecError::Invalid)?;
        let mut evidence: Vec<usize> = fit.repeated.iter().map(|at| self.exchanges[*at].request).collect();
        evidence.sort_unstable();
        evidence.dedup();
        evidence.truncate(MAX_EVIDENCE);
        let selectors = parts
            .iter()
            .map(|candidate| Selector {
                echoed: self.is_echoed(&candidate.source),
                source: candidate.source.clone(),
                distinct_values: distinct_values(&candidate.values),
                coverage: (fit.coverage * CONFIDENCE_SCALE).round() / CONFIDENCE_SCALE,
                confidence,
                evidence: evidence.clone(),
            })
            .collect();
        Ok(Some(TypeSelectors {
            message: self.id.to_owned(),
            selectors,
        }))
    }

    fn is_echoed(&self, source: &SelectorSource) -> bool {
        match source {
            SelectorSource::Field { field } => self.echoed_fields.contains(field),
            SelectorSource::JsonPath { path } => self.echoed_paths.contains(path.as_str()),
        }
    }

    /// Campos do pedido e caminhos escalares do corpo que podem selecionar: os que mudam sozinhos por troca (contador,
    /// horário, valor volátil) ou medem o pedido (tamanho, soma) não entram. O eco entra: o caminho é ecoado e seleciona.
    fn candidates(&self) -> Vec<Candidate> {
        let mut sources = Vec::new();
        let body_field = self.body.map(|body| body.field);
        for (position, field) in self.request.fields.iter().enumerate() {
            if Some(position) != body_field && !is_self_changing(&field.semantics) {
                sources.push(SelectorSource::Field { field: position });
            }
        }
        for field in self.body.iter().flat_map(|body| body.schema.json_fields()) {
            if is_scalar(field.json_type) && !is_self_changing_json(&field.semantics) && !field.path.contains("[]") {
                sources.push(SelectorSource::JsonPath {
                    path: field.path.clone(),
                });
            }
        }
        sources
            .into_iter()
            .map(|source| Candidate {
                values: self
                    .exchanges
                    .iter()
                    .map(|exchange| source.read(self.request, self.body, exchange.bytes))
                    .collect(),
                source,
            })
            .collect()
    }

    /// Pares de candidatos (valor junto) para quando nenhum campo sozinho determina a resposta.
    fn pairs<'c>(&self, candidates: &'c [Candidate]) -> Vec<(Vec<&'c Candidate>, Fit)> {
        let varying: Vec<&Candidate> = candidates
            .iter()
            .filter(|candidate| distinct_values(&candidate.values) >= 2)
            .take(MAX_PAIR_CANDIDATES)
            .collect();
        let mut fits = Vec::new();
        for (at, first) in varying.iter().enumerate() {
            for second in &varying[at + 1..] {
                let joined: Vec<Option<Vec<u8>>> = first
                    .values
                    .iter()
                    .zip(&second.values)
                    .map(|(a, b)| Some(join(a.as_deref()?, b.as_deref()?)))
                    .collect();
                if let Some(fit) = evaluate(&joined, &self.exchanges) {
                    fits.push((vec![*first, *second], fit));
                }
            }
        }
        fits
    }
}

/// Maior pureza, depois maior cobertura, depois menos valores distintos (a explicação mais simples).
fn best_fit<'c>(fits: impl IntoIterator<Item = (Vec<&'c Candidate>, Fit)>) -> Option<(Vec<&'c Candidate>, Fit)> {
    fits.into_iter().max_by(|(_, a), (_, b)| {
        a.purity
            .total_cmp(&b.purity)
            .then(a.coverage.total_cmp(&b.coverage))
            .then(b.distinct.cmp(&a.distinct))
    })
}

/// Um valor com o tamanho na frente, para dois valores colados não se confundirem com outro par.
fn join(first: &[u8], second: &[u8]) -> Vec<u8> {
    let mut joined = Vec::with_capacity(first.len() + second.len() + 8);
    joined.extend_from_slice(&(first.len() as u64).to_be_bytes());
    joined.extend_from_slice(first);
    joined.extend_from_slice(second);
    joined
}

fn distinct_values(values: &[Option<Vec<u8>>]) -> usize {
    values.iter().flatten().collect::<BTreeSet<_>>().len()
}

/// Dependência funcional valor → assinatura da resposta, com os mínimos de cobertura, pureza e variação.
fn evaluate(values: &[Option<Vec<u8>>], exchanges: &[Exchange<'_>]) -> Option<Fit> {
    let mut groups: HashMap<&[u8], Vec<usize>> = HashMap::new();
    for (at, value) in values.iter().enumerate() {
        if let Some(value) = value {
            groups.entry(value.as_slice()).or_default().push(at);
        }
    }
    let total: usize = groups.values().map(Vec::len).sum();
    if total < MIN_EXCHANGES || groups.len() < 2 {
        return None;
    }
    let repeated_groups: Vec<&Vec<usize>> = groups.values().filter(|members| members.len() >= 2).collect();
    let covered: usize = repeated_groups.iter().map(|members| members.len()).sum();
    if covered < MIN_REPEATED || (covered as f64) / (total as f64) < MIN_COVERAGE {
        return None;
    }
    let agreeing: usize = repeated_groups
        .iter()
        .map(|members| majority(members.iter().map(|at| exchanges[*at].signature.as_slice())))
        .sum();
    let purity = agreeing as f64 / covered as f64;
    let baseline =
        majority(groups.values().flatten().map(|at| exchanges[*at].signature.as_slice())) as f64 / total as f64;
    if purity < MIN_PURITY || baseline > MAX_BASELINE {
        return None;
    }
    let mut repeated: Vec<usize> = repeated_groups.into_iter().flatten().copied().collect();
    repeated.sort_unstable();
    Some(Fit {
        purity,
        coverage: covered as f64 / total as f64,
        distinct: groups.len(),
        repeated,
    })
}

/// Quantas vezes aparece o item mais comum.
fn majority<'a>(items: impl Iterator<Item = &'a [u8]>) -> usize {
    let mut counts: HashMap<&[u8], usize> = HashMap::new();
    for item in items {
        *counts.entry(item).or_default() += 1;
    }
    counts.values().copied().max().unwrap_or(0)
}

fn message_bytes<'a>(flows: &'a [Flow], types: &TypeAnalysis, index: usize) -> Option<&'a [u8]> {
    let reference = types.messages.get(index)?;
    flows.get(reference.flow)?.data.get(reference.range.clone())
}

/// As partes da assinatura da resposta, por posição de campo: os bytes dos campos que não mudam sozinhos e, do corpo
/// JSON, só a forma (caminho e tipo). Leituras repetidas de um recurso variam o valor e mantêm a forma. Campo derivado
/// por regra (eco do pedido, tamanho, soma) não descreve o recurso: varia com o pedido ou com a mensagem.
fn signature_parts(
    response: &MessageType,
    body: Option<&MessageBody>,
    bytes: &[u8],
    request_values: &[Vec<u8>],
) -> Vec<(usize, Vec<u8>)> {
    let mut parts = Vec::new();
    for (position, field) in response.fields.iter().enumerate() {
        let echoed = matches!(field.semantics, SemanticClass::Echo) || field.rule.is_some();
        if is_self_changing(&field.semantics) || echoed {
            continue;
        }
        let Some(span) = response.field_span(bytes, position) else {
            parts.push((position, vec![0]));
            continue;
        };
        if body.is_some_and(|body| body.field == position) {
            parts.push((position, json_shape(bytes.get(span.start..).unwrap_or_default())));
        } else {
            let value = bytes.get(span).unwrap_or_default().to_vec();
            // Valor igual a um campo do pedido é cópia dele (eco ainda sem regra): não descreve o recurso.
            if value.len() >= MIN_COPY_LEN && request_values.contains(&value) {
                continue;
            }
            parts.push((position, value));
        }
    }
    parts
}

/// Uma resposta lida: índice do pedido, bytes do pedido e as partes da assinatura.
type Reply<'a> = (usize, &'a [u8], Vec<(usize, Vec<u8>)>);

/// Os valores dos campos do pedido, para reconhecer na resposta o que foi copiado dele.
fn request_values(request: &MessageType, bytes: &[u8]) -> Vec<Vec<u8>> {
    (0..request.fields.len())
        .filter_map(|position| request.field_span(bytes, position))
        .filter_map(|span| bytes.get(span).map(<[u8]>::to_vec))
        .collect()
}

/// Posições de campo que quase nunca repetem valor entre as respostas (horário em texto, identificador de sessão): um
/// valor que muda a cada troca não identifica o recurso e só esconderia a dependência.
fn noisy_parts(replies: &[Reply<'_>]) -> BTreeSet<usize> {
    let mut values: BTreeMap<usize, BTreeSet<&[u8]>> = BTreeMap::new();
    for (_, _, parts) in replies {
        for (position, value) in parts {
            values.entry(*position).or_default().insert(value.as_slice());
        }
    }
    if replies.len() < MIN_EXCHANGES {
        return BTreeSet::new();
    }
    values
        .into_iter()
        .filter(|(_, distinct)| distinct.len() * 2 > replies.len())
        .map(|(position, _)| position)
        .collect()
}

fn join_signature(response: &MessageType, parts: &[(usize, Vec<u8>)], noisy: &BTreeSet<usize>) -> Vec<u8> {
    let mut out = response.id.as_bytes().to_vec();
    for (position, value) in parts.iter().filter(|(position, _)| !noisy.contains(position)) {
        out.extend_from_slice(&(*position as u64).to_be_bytes());
        out.extend_from_slice(value);
    }
    out
}

/// Os pares caminho:tipo do corpo, em ordem estável. Corpo que não é JSON deixa a forma vazia.
fn json_shape(text: &[u8]) -> Vec<u8> {
    let Some(scan) = scan_json_prefix(text) else {
        return Vec::new();
    };
    let shape: BTreeSet<String> = scan
        .nodes
        .iter()
        .map(|node| format!("{}:{}", node.path, node.kind.as_str()))
        .collect();
    shape.into_iter().collect::<Vec<_>>().join("\n").into_bytes()
}

/// Campo que muda por troca sem depender do pedido, ou que mede a mensagem.
fn is_self_changing(class: &SemanticClass) -> bool {
    match class {
        SemanticClass::Counter
        | SemanticClass::Timestamp
        | SemanticClass::Volatile
        | SemanticClass::Size
        | SemanticClass::Checksum
        | SemanticClass::SessionId => true,
        SemanticClass::Constant { .. }
        | SemanticClass::Variants { .. }
        | SemanticClass::Enumeration { .. }
        | SemanticClass::String { .. }
        | SemanticClass::Echo
        | SemanticClass::Unknown => false,
    }
}

fn is_self_changing_json(class: &JsonClass) -> bool {
    match class {
        JsonClass::Counter { .. }
        | JsonClass::Timestamp { .. }
        | JsonClass::TimestampOffset { .. }
        | JsonClass::Volatile
        | JsonClass::ListLength { .. } => true,
        JsonClass::Constant { .. } | JsonClass::Enumeration { .. } | JsonClass::Echo { .. } | JsonClass::Unknown => {
            false
        }
    }
}

fn is_scalar(json_type: JsonType) -> bool {
    match json_type {
        JsonType::Bool | JsonType::Integer | JsonType::Number | JsonType::String => true,
        JsonType::Null | JsonType::Array | JsonType::Object | JsonType::Mixed => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exchanges(signatures: &[&str]) -> Vec<Exchange<'static>> {
        signatures
            .iter()
            .enumerate()
            .map(|(request, signature)| Exchange {
                request,
                bytes: &[],
                signature: signature.as_bytes().to_vec(),
            })
            .collect()
    }

    fn values(items: &[&str]) -> Vec<Option<Vec<u8>>> {
        items.iter().map(|item| Some(item.as_bytes().to_vec())).collect()
    }

    #[test]
    fn given_a_value_that_fixes_the_response_when_evaluated_then_it_fits_fully() {
        let values = values(&["a", "b", "a", "b", "c", "c", "a", "b"]);
        let exchanges = exchanges(&["A", "B", "A", "B", "C", "C", "A", "B"]);
        let fit = evaluate(&values, &exchanges).expect("a selector");
        assert!((fit.purity - 1.0).abs() < f64::EPSILON);
        assert_eq!(fit.distinct, 3);
    }

    #[test]
    fn given_a_value_that_never_repeats_when_evaluated_then_it_is_no_selector() {
        let values = values(&["1", "2", "3", "4", "5", "6", "7", "8"]);
        let exchanges = exchanges(&["A", "B", "A", "B", "C", "C", "A", "B"]);
        assert!(evaluate(&values, &exchanges).is_none());
    }

    #[test]
    fn given_the_same_response_for_every_value_when_evaluated_then_it_is_no_selector() {
        let values = values(&["a", "b", "a", "b", "c", "c", "a", "b"]);
        let exchanges = exchanges(&["R"; 8]);
        assert!(evaluate(&values, &exchanges).is_none());
    }

    #[test]
    fn given_a_value_unrelated_to_the_response_when_evaluated_then_it_is_no_selector() {
        let values = values(&["a", "a", "a", "a", "b", "b", "b", "b"]);
        let exchanges = exchanges(&["A", "B", "A", "B", "A", "B", "A", "B"]);
        assert!(evaluate(&values, &exchanges).is_none());
    }

    #[test]
    fn given_too_few_exchanges_when_evaluated_then_it_is_no_selector() {
        let values = values(&["a", "b", "a", "b"]);
        let exchanges = exchanges(&["A", "B", "A", "B"]);
        assert!(evaluate(&values, &exchanges).is_none());
    }

    #[test]
    fn given_a_field_that_changes_on_every_reply_when_looking_for_noise_then_it_is_marked() {
        let reply = |clock: u8, kind: u8| -> Reply<'static> { (0, &[], vec![(0, vec![clock]), (1, vec![kind])]) };
        let replies: Vec<_> = (0..8).map(|at| reply(at, at % 2)).collect();
        assert_eq!(noisy_parts(&replies), BTreeSet::from([0]));
    }

    #[test]
    fn given_too_few_replies_when_looking_for_noise_then_nothing_is_marked() {
        let replies = vec![(0, &[][..], vec![(0, vec![1])]), (1, &[][..], vec![(0, vec![2])])];
        assert!(noisy_parts(&replies).is_empty());
    }
}
