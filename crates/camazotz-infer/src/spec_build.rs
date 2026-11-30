//! Montagem da especificação a partir do encadeamento enquadramento, tipos, campos e detectores.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use camazotz_capture::Direction;
use camazotz_spec::{
    ChecksumPosition, Confidence, Field, FieldRule, Initiative, InitiativeBasis, MessageRole, Override, Protocol,
    SemanticClass, Spec, SpecError, StateMachine,
};

use crate::analyze::analyze;
use crate::detect::{DetectionAnalysis, detect_fields};
use crate::detect_checksum::ChecksumFinding;
use crate::fields::{FieldAnalysis, infer_fields};
use crate::flow::Flow;
use crate::fsm::{StatesOptions, infer_states};
use crate::json_fields::infer_json_bodies;
use crate::message_types::{InferredType, TypeAnalysis, infer_types};
use crate::overrides::OverrideWarning;
use crate::timing::{SessionClose, infer_timing};

/// Mensagens do tipo sem pedido pendente que bastam para chamar de iniciativa do dispositivo ("mais de uma ocasião").
const MIN_UNSOLICITED_OCCURRENCES: usize = 2;

/// O tipo só é iniciativa se ao menos 1 em cada `MIN_UNSOLICITED_RATIO` mensagens dele está sem pedido pendente
/// (metade); abaixo disso ele é resposta, e as sobras são ruído.
const MIN_UNSOLICITED_RATIO: usize = 2;

/// Intervalos entre mensagens espontâneas que bastam para julgar se o ritmo é regular; com menos, não há como refutar.
const MIN_GAPS_TO_JUDGE_RHYTHM: usize = 2;

/// Coeficiente de variação (desvio / média) máximo dos intervalos para o ritmo contar como periódico.
const MAX_RHYTHM_VARIATION: f64 = 0.5;

const NS_PER_MS: f64 = 1_000_000.0;

/// O que a captura sabe além dos tipos para decidir a iniciativa: a ordem de chegada (os dois sentidos juntos) e os
/// instantes das mensagens. Sem a ordem de chegada não há como dizer quem veio logo depois de quem; sem instantes
/// não há como medir ritmo.
#[derive(Debug, Clone, Copy, Default)]
pub struct InitiativeEvidence<'a> {
    /// Índices de mensagem de `TypeAnalysis::messages` na ordem em que chegaram.
    pub arrival: Option<&'a [usize]>,
    /// Instante (ns) de cada mensagem, por índice de mensagem.
    pub times_ns: &'a [Option<u64>],
}

/// Contexto das mensagens do dispositivo, calculado uma vez para todos os tipos.
struct Timeline<'a> {
    evidence: InitiativeEvidence<'a>,
    /// Mensagens do dispositivo cuja antecessora imediata na sessão é do cliente (só com ordem de chegada).
    after_client: BTreeSet<usize>,
    /// Posição de cada mensagem na ordem de chegada.
    position: BTreeMap<usize, usize>,
    /// Tipo de resposta do dispositivo -> tipo de pedido que o precede logo antes na maioria das ocorrências de
    /// ambos (o pareamento por vizinhança, para o que o pareamento da análise de tipos não ligou).
    neighbours: BTreeMap<String, String>,
}

impl<'a> Timeline<'a> {
    fn new(types: &TypeAnalysis, evidence: InitiativeEvidence<'a>) -> Self {
        let mut after_client = BTreeSet::new();
        let mut position = BTreeMap::new();
        let mut neighbours = BTreeMap::new();
        if let Some(order) = evidence.arrival {
            let mut type_of: BTreeMap<usize, &str> = BTreeMap::new();
            for kind in &types.types {
                for &index in &kind.messages {
                    type_of.insert(index, kind.id.as_str());
                }
            }
            // Pares (mensagem do cliente, mensagem do dispositivo que a atende) na mesma sessão, na ordem de chegada.
            // O cliente pode mandar vários pedidos de uma vez: a rajada forma uma fila e as próximas mensagens do
            // dispositivo a consomem em ordem, em vez de só a primeira contar como resposta. Uma mensagem do cliente
            // que chega depois de uma do dispositivo começa uma rajada nova.
            let mut burst: BTreeMap<_, (Direction, VecDeque<usize>)> = BTreeMap::new();
            let mut follows: Vec<(usize, usize)> = Vec::new();
            for (at, &index) in order.iter().enumerate() {
                let Some(message) = types.messages.get(index) else {
                    continue;
                };
                position.insert(index, at);
                let (last, owed) = burst
                    .entry(message.session)
                    .or_insert_with(|| (message.direction, VecDeque::new()));
                match message.direction {
                    Direction::ToDevice => {
                        if *last == Direction::FromDevice {
                            owed.clear();
                        }
                        owed.push_back(index);
                    }
                    Direction::FromDevice => {
                        if let Some(client) = owed.pop_front() {
                            follows.push((client, index));
                        }
                    }
                }
                *last = message.direction;
            }
            // Só é resposta a que o tipo do pedido costuma ter: o tipo do cliente é seguido por esse tipo do
            // dispositivo em metade das ocorrências ou mais. Seguir o cliente por coincidência (um empurrão do
            // dispositivo depois de uma confirmação) não basta.
            let mut occurrences: BTreeMap<&str, usize> = BTreeMap::new();
            for kind in &types.types {
                if kind.direction == Direction::ToDevice {
                    occurrences.insert(kind.id.as_str(), kind.messages.len());
                }
            }
            let mut pair_count: BTreeMap<(&str, &str), usize> = BTreeMap::new();
            for &(client, device) in &follows {
                if let (Some(&c), Some(&d)) = (type_of.get(&client), type_of.get(&device)) {
                    *pair_count.entry((c, d)).or_default() += 1;
                }
            }
            let device_total = |id: &str| {
                types
                    .types
                    .iter()
                    .find(|kind| kind.id == id)
                    .map_or(0, |kind| kind.messages.len())
            };
            for &(client, device) in &follows {
                if let (Some(&c), Some(&d)) = (type_of.get(&client), type_of.get(&device)) {
                    let total = occurrences.get(c).copied().unwrap_or(0);
                    if total > 0 && pair_count[&(c, d)] * MIN_UNSOLICITED_RATIO >= total {
                        after_client.insert(device);
                    }
                }
            }
            // Pedido que o tipo de resposta segue na maioria das ocorrências dos dois lados: é o par dele.
            let mut best: BTreeMap<&str, (usize, &str)> = BTreeMap::new();
            for (&(c, d), &count) in &pair_count {
                let client_total = occurrences.get(c).copied().unwrap_or(0);
                if count * MIN_UNSOLICITED_RATIO >= client_total
                    && count * MIN_UNSOLICITED_RATIO >= device_total(d)
                    && best.get(d).is_none_or(|&(top, _)| count > top)
                {
                    best.insert(d, (count, c));
                }
            }
            neighbours = best
                .into_iter()
                .map(|(d, (_, c))| (d.to_string(), c.to_string()))
                .collect();
        }
        Self {
            evidence,
            after_client,
            position,
            neighbours,
        }
    }

    /// Há mensagem do cliente na sessão entre as duas posições de chegada?
    fn client_between(&self, types: &TypeAnalysis, from: usize, to: usize) -> bool {
        let (Some(order), Some(&start), Some(&end)) =
            (self.evidence.arrival, self.position.get(&from), self.position.get(&to))
        else {
            return false;
        };
        let session = types.messages[from].session;
        order[start + 1..end].iter().any(|&index| {
            types
                .messages
                .get(index)
                .is_some_and(|message| message.session == session && message.direction == Direction::ToDevice)
        })
    }
}

/// Iniciativa de cada tipo de resposta do dispositivo, quando a captura mostra evidência: o tipo aparece sem pedido
/// pendente (nenhum pareamento o liga a um pedido, e o cliente não falou logo antes) em mais de uma ocasião, num ritmo
/// que não vem do cliente, ou é a primeira mensagem do dispositivo na sessão e nenhum pedido a precede. A evidência
/// são os índices das mensagens sem pedido. Sem nenhum tipo de pedido, nada é iniciativa: o que o dispositivo diz é
/// resposta que o pareamento não soube ligar.
fn initiatives<'a>(
    types: &'a TypeAnalysis,
    evidence: InitiativeEvidence<'_>,
) -> (BTreeMap<&'a str, Initiative>, BTreeMap<String, String>) {
    let mut found = BTreeMap::new();
    if !types.types.iter().any(|kind| kind.role == MessageRole::Request) {
        return (found, BTreeMap::new());
    }
    let answered: BTreeSet<usize> = types
        .types
        .iter()
        .filter_map(|kind| kind.responds_to.as_ref())
        .flat_map(|pairing| {
            pairing
                .links()
                .flat_map(|(_, pairs)| pairs.iter().map(|(_, response)| *response))
        })
        .collect();
    let mut first_of_session: BTreeMap<_, usize> = BTreeMap::new();
    for (index, message) in types.messages.iter().enumerate() {
        if message.direction == Direction::FromDevice {
            first_of_session.entry(message.session).or_insert(index);
        }
    }
    let first_messages: BTreeSet<usize> = first_of_session.into_values().collect();
    let timeline = Timeline::new(types, evidence);

    for kind in &types.types {
        if kind.role != MessageRole::Response || kind.direction != Direction::FromDevice {
            continue;
        }
        if let Some(initiative) = initiative_of(types, kind, &answered, &first_messages, &timeline) {
            found.insert(kind.id.as_str(), initiative);
        }
    }
    (found, timeline.neighbours)
}

fn initiative_of(
    types: &TypeAnalysis,
    kind: &InferredType,
    answered: &BTreeSet<usize>,
    first_messages: &BTreeSet<usize>,
    timeline: &Timeline<'_>,
) -> Option<Initiative> {
    let unsolicited: Vec<usize> = kind
        .messages
        .iter()
        .copied()
        .filter(|message| !answered.contains(message) && !timeline.after_client.contains(message))
        .collect();
    if unsolicited.len() * MIN_UNSOLICITED_RATIO < kind.messages.len() {
        return None;
    }
    let periodic =
        unsolicited.len() >= MIN_UNSOLICITED_OCCURRENCES && has_independent_rhythm(types, &unsolicited, timeline);
    let basis = if periodic {
        InitiativeBasis::UnsolicitedRepeated
    } else if unsolicited.iter().any(|message| first_messages.contains(message)) {
        InitiativeBasis::FirstOfSession
    } else {
        return None;
    };
    Some(Initiative {
        basis,
        evidence: unsolicited,
    })
}

/// O ritmo das mensagens espontâneas não depende do cliente: os intervalos entre mensagens consecutivas da mesma
/// sessão, sem mensagem do cliente no meio, são regulares. Com poucos intervalos (ou sem instantes) não há como
/// refutar, e a repetição sem pedido basta.
fn has_independent_rhythm(types: &TypeAnalysis, unsolicited: &[usize], timeline: &Timeline<'_>) -> bool {
    let time_of = |index: usize| timeline.evidence.times_ns.get(index).copied().flatten();
    let mut by_session: BTreeMap<_, Vec<usize>> = BTreeMap::new();
    for &index in unsolicited {
        by_session.entry(types.messages[index].session).or_default().push(index);
    }
    let mut gaps_ms: Vec<f64> = Vec::new();
    for messages in by_session.values_mut() {
        messages.sort_by_key(|index| timeline.position.get(index).copied().unwrap_or(*index));
        for pair in messages.windows(2) {
            if timeline.client_between(types, pair[0], pair[1]) {
                continue;
            }
            if let Some(gap) = time_of(pair[0])
                .zip(time_of(pair[1]))
                .and_then(|(from, to)| to.checked_sub(from))
            {
                gaps_ms.push(gap as f64 / NS_PER_MS);
            }
        }
    }
    if gaps_ms.len() < MIN_GAPS_TO_JUDGE_RHYTHM {
        return true;
    }
    let mean = gaps_ms.iter().sum::<f64>() / gaps_ms.len() as f64;
    let variance = gaps_ms.iter().map(|gap| (gap - mean).powi(2)).sum::<f64>() / gaps_ms.len() as f64;
    mean > 0.0 && variance.sqrt() / mean <= MAX_RHYTHM_VARIATION
}

/// Monta a especificação: tipos de mensagem com opcode, sentido e pareamento, e os campos de cada um com a classe
/// semântica, a confiança e as mensagens de evidência. Campo que nenhum detector explicou fica `unknown`, com a
/// confiança da divisão em campos. A confiança de um campo classificado é a menor entre a da classe e a da divisão.
///
/// A máquina de estados sai das sessões com a ordem entre os sentidos reconstruída por alternância; quem tem a ordem
/// de chegada da captura usa [`build_spec_with_states`].
///
/// Devolve erro se o resultado não passa na validação da especificação, para nunca entregar um arquivo que não se lê
/// de volta.
pub fn build_spec(
    protocol: Protocol,
    types: &TypeAnalysis,
    fields: &FieldAnalysis,
    detections: &DetectionAnalysis,
) -> Result<Spec, SpecError> {
    let states = infer_states(types, None, StatesOptions::default());
    build_spec_with_states(protocol, types, fields, detections, states)
}

/// Como [`build_spec`], com a máquina de estados já inferida (ou `None` para a especificação sair sem a seção).
pub fn build_spec_with_states(
    protocol: Protocol,
    types: &TypeAnalysis,
    fields: &FieldAnalysis,
    detections: &DetectionAnalysis,
    states: Option<StateMachine>,
) -> Result<Spec, SpecError> {
    build_spec_with_evidence(
        protocol,
        types,
        fields,
        detections,
        states,
        InitiativeEvidence::default(),
    )
}

/// Como [`build_spec_with_states`], com a ordem de chegada e os instantes da captura para decidir a iniciativa: uma
/// mensagem do dispositivo que vem logo depois de uma do cliente é resposta, e o ritmo periódico precisa valer sem o
/// cliente.
pub fn build_spec_with_evidence(
    protocol: Protocol,
    types: &TypeAnalysis,
    fields: &FieldAnalysis,
    detections: &DetectionAnalysis,
    states: Option<StateMachine>,
    evidence: InitiativeEvidence<'_>,
) -> Result<Spec, SpecError> {
    let mut spec = Spec::new(protocol);
    spec.states = states;
    let (initiatives, neighbours) = initiatives(types, evidence);
    for kind in &types.types {
        let mut message = kind.to_message_type();
        // Resposta ligada por valor repete o pedido, então não é iniciativa; sem a ordem de chegada ela pareceria uma, e
        // o eco achado por esse pareamento ficaria sem pedido.
        let linked = detections.linked.get(kind.id.as_str());
        message.initiative = initiatives.get(kind.id.as_str()).filter(|_| linked.is_none()).cloned();
        if message.responds_to.is_none() && message.initiative.is_none() && message.role == MessageRole::Response {
            message.responds_to = linked.or_else(|| neighbours.get(kind.id.as_str())).cloned();
        }
        let analysed = fields.types.iter().find(|candidate| candidate.type_id == kind.id);
        let detected = detections.types.iter().find(|candidate| candidate.type_id == kind.id);
        if let Some(analysed) = analysed {
            message.fields = analysed.to_fields();
            for (index, field) in message.fields.iter_mut().enumerate() {
                let Some(detection) = detected.and_then(|found| found.fields.get(index)) else {
                    continue;
                };
                if detection.semantics == SemanticClass::Unknown {
                    continue;
                }
                let confidence = f64::from(detection.confidence).min(field.confidence.get());
                field.semantics = detection.semantics.clone();
                field.confidence = Confidence::new(confidence.clamp(0.0, 1.0)).map_err(SpecError::Invalid)?;
                field.evidence = detection.messages.clone();
                field.rule = detection.rule;
            }
            if let Some(finding) = detected.and_then(|found| found.checksum.as_ref()) {
                carve_checksum(&mut message.fields, finding)?;
            }
        }
        spec.messages.push(message);
    }
    inherit_single_occurrence_classes(&mut spec, types, fields)?;
    spec.validate()?;
    Ok(spec)
}

/// Garante um campo exato para o checksum achado: os campos que a divisão em campos cruzou com o trecho dele (o CRC
/// colado ao fim de um corpo variável, por exemplo) são cortados ou removidos, e o campo do checksum entra no lugar. A
/// posição `End` conta do fim da mensagem de referência. Um campo cortado perde a classe, que foi inferida sobre a
/// largura antiga.
fn carve_checksum(fields: &mut Vec<Field>, finding: &ChecksumFinding) -> Result<(), SpecError> {
    let Some(message_end) = fields.iter().map(|field| field.offset + field.width).max() else {
        return Ok(());
    };
    let offset = match finding.rule.position {
        ChecksumPosition::End => message_end.checked_sub(finding.width),
        ChecksumPosition::Fixed => Some(finding.offset),
    };
    let Some(offset) = offset.filter(|offset| offset + finding.width <= message_end) else {
        return Ok(());
    };
    let span_end = offset + finding.width;
    // `width_from` cita um índice; o corte muda os índices, então a referência é refeita pela posição.
    let sized: Vec<(usize, usize)> = fields
        .iter()
        .filter_map(|field| Some((field.offset, fields.get(field.width_from?)?.offset)))
        .collect();
    let mut carved: Vec<Field> = Vec::with_capacity(fields.len() + 1);
    for field in fields.drain(..) {
        let (start, end) = (field.offset, field.offset + field.width);
        if end <= offset || start >= span_end {
            carved.push(field);
            continue;
        }
        let stale = |mut piece: Field| {
            piece.semantics = SemanticClass::Unknown;
            piece.rule = None;
            piece.width_from = None;
            piece
        };
        if start < offset {
            let mut left = stale(field.clone());
            left.width = offset - start;
            carved.push(left);
        }
        if end > span_end {
            let mut right = stale(field);
            right.offset = span_end;
            right.width = end - span_end;
            carved.push(right);
        }
    }
    carved.push(Field {
        name: String::new(),
        offset,
        width: finding.width,
        endianness: finding.rule.endianness,
        semantics: SemanticClass::Checksum,
        confidence: Confidence::new(f64::from(finding.confidence).clamp(0.0, 1.0)).map_err(SpecError::Invalid)?,
        evidence: finding.messages.clone(),
        rule: Some(FieldRule::Checksum(finding.rule)),
        delimiter: None,
        width_from: None,
    });
    carved.sort_by_key(|field| field.offset);
    for (index, field) in carved.iter_mut().enumerate() {
        field.name = format!("field_{index:02}");
    }
    for (offset, source) in sized {
        let source = carved
            .iter()
            .position(|field| field.offset == source && field.semantics != SemanticClass::Checksum);
        if let Some(field) = carved.iter_mut().find(|field| field.offset == offset)
            && field.width_from.is_some()
        {
            field.width_from = source;
        }
    }
    *fields = carved;
    Ok(())
}

/// Fator da confiança de um campo herdado ou constante de um tipo com uma mensagem só.
const SINGLE_SAMPLE_FACTOR: f32 = 0.5;

/// Classes que mudam de mensagem para mensagem: uma amostra não as explica, mas o cabeçalho comum sim.
fn is_dynamic(class: &SemanticClass) -> bool {
    matches!(
        class,
        SemanticClass::Echo
            | SemanticClass::Timestamp
            | SemanticClass::Volatile
            | SemanticClass::Size
            | SemanticClass::Counter
            | SemanticClass::Checksum
            | SemanticClass::SessionId
    )
}

/// Tipo irmão que empresta as classes: mesmo sentido e mesma chave, com mais de uma mensagem. Entre os de texto vence o
/// de mesmo número de tokens (mesmo layout), depois o que tem mais mensagens; os de fora de texto precisam do mesmo
/// número de campos (cabeçalho comum).
fn donor_of(spec: &Spec, types: &TypeAnalysis, fields: &FieldAnalysis, index: usize) -> Option<usize> {
    let own = &types.types[index];
    let key = own.type_key.as_ref()?;
    let own_fields = &fields.types[index];
    types
        .types
        .iter()
        .enumerate()
        .filter(|(other, kind)| {
            *other != index
                && kind.direction == own.direction
                && kind.messages.len() >= 2
                && kind
                    .type_key
                    .as_ref()
                    .is_some_and(|other_key| (other_key.index, other_key.separator) == (key.index, key.separator))
                && ((own_fields.is_text() && fields.types[*other].is_text())
                    || spec.messages[*other].fields.len() == spec.messages[index].fields.len())
        })
        .max_by_key(|(other, kind)| {
            (
                fields.types[*other].raw_tokens() == own_fields.raw_tokens(),
                kind.messages.len(),
            )
        })
        .map(|(other, _)| other)
}

/// O campo do doador que está na mesma posição que o campo `position` do tipo: pelo token (do começo até a chave, do
/// fim depois dela) nos tipos de texto, e pela posição nos demais.
fn donor_field_of(
    fields: &FieldAnalysis,
    index: usize,
    donor: usize,
    key_token: usize,
    position: usize,
) -> Option<usize> {
    let (own, other) = (&fields.types[index], &fields.types[donor]);
    if !own.is_text() || !other.is_text() {
        return Some(position);
    }
    let anchor = own.token_anchor(position, key_token)?;
    (0..other.fields.len()).find(|candidate| other.token_anchor(*candidate, key_token) == Some(anchor))
}

/// Tipo visto uma vez não dá amostra para inferir regra: os campos dinâmicos herdam a classe da mesma posição nos
/// tipos com a mesma chave, e o resto fica constante, com confiança baixa. Em texto a posição é a do token em relação
/// à chave, e não o número de campos: o tipo visto uma vez pode ter outro layout que os irmãos (um token opcional a
/// menos).
fn inherit_single_occurrence_classes(
    spec: &mut Spec,
    types: &TypeAnalysis,
    fields: &FieldAnalysis,
) -> Result<(), SpecError> {
    for (index, kind) in types.types.iter().enumerate() {
        let Some(key) = kind.type_key.as_ref().filter(|_| kind.messages.len() == 1) else {
            continue;
        };
        let donor = donor_of(spec, types, fields, index);
        let donor_message = donor.map(|donor| spec.messages[donor].clone());
        for position in 0..spec.messages[index].fields.len() {
            let inherited = donor.zip(donor_message.as_ref()).and_then(|(donor, message)| {
                let matched = donor_field_of(fields, index, donor, key.index, position)?;
                message.fields.get(matched).filter(|field| is_dynamic(&field.semantics))
            });
            let field = &mut spec.messages[index].fields[position];
            // Um campo já classificado por forma (timestamp, endpoint) com uma amostra só não troca de classe.
            let by_shape = matches!(field.semantics, SemanticClass::Timestamp | SemanticClass::Volatile);
            let confidence = match inherited.filter(|_| !by_shape) {
                Some(donor_field) => {
                    field.semantics = donor_field.semantics.clone();
                    field.rule = donor_field.rule;
                    field.evidence = kind.messages.clone();
                    donor_field.confidence.get() * f64::from(SINGLE_SAMPLE_FACTOR)
                }
                None => field.confidence.get().min(f64::from(SINGLE_SAMPLE_FACTOR)),
            };
            field.confidence = Confidence::new(confidence.clamp(0.0, 1.0)).map_err(SpecError::Invalid)?;
        }
    }
    Ok(())
}

/// Acrescenta à especificação os corpos JSON dos tipos de mensagem (esquema por caminho). Spec sem corpo JSON sai igual.
pub fn with_json_bodies(
    mut spec: Spec,
    flows: &[Flow],
    types: &TypeAnalysis,
    fields: &FieldAnalysis,
) -> Result<Spec, SpecError> {
    spec.bodies = infer_json_bodies(flows, types, fields);
    spec.validate()?;
    Ok(spec)
}

/// Acrescenta o modelo de tempo medido dos instantes das mensagens (`times_ns` por índice de mensagem). Sem horários,
/// ou sem nada que meça, a especificação sai igual.
pub fn with_timing(
    mut spec: Spec,
    types: &TypeAnalysis,
    times_ns: &[Option<u64>],
    closes: &[SessionClose],
) -> Result<Spec, SpecError> {
    spec.timing = infer_timing(types, times_ns, closes);
    spec.validate()?;
    Ok(spec)
}

/// Reaplica à especificação inferida os ajustes do humano de uma análise anterior (`Spec::overrides`). Devolve os
/// avisos dos ajustes que já não casam com nada; eles ficam na lista. Sem ajustes a especificação sai igual.
pub fn with_overrides(mut spec: Spec, overrides: &[Override]) -> Result<(Spec, Vec<OverrideWarning>), SpecError> {
    let warnings = crate::overrides::apply_overrides(&mut spec, overrides);
    spec.validate()?;
    Ok((spec, warnings))
}

/// O encadeamento inteiro sobre os fluxos de uma captura: enquadramento, tipos, campos, detectores e montagem.
pub fn infer_spec(protocol: Protocol, flows: &[Flow]) -> Result<Spec, SpecError> {
    let analyses = analyze(flows);
    let types = infer_types(flows, &analyses);
    let fields = infer_fields(flows, &analyses, &types);
    let detections = detect_fields(flows, &types, &fields);
    let spec = build_spec(protocol, &types, &fields, &detections)?;
    let spec = with_json_bodies(spec, flows, &types, &fields)?;
    let spec = crate::structure_build::with_structures(spec, flows, &types)?;
    let spec = crate::node_key::with_tlv_keys(spec, flows, &types)?;
    let spec = crate::data::with_data(spec, flows, &types, None)?;
    crate::selector::with_selectors(spec, flows, &types)
}

#[cfg(test)]
mod tests {
    use camazotz_spec::{ChecksumAlgorithm, ChecksumRule, Endianness};

    use super::*;

    fn field(offset: usize, width: usize, width_from: Option<usize>) -> Field {
        Field {
            name: format!("field_at_{offset}"),
            offset,
            width,
            endianness: Endianness::Big,
            semantics: SemanticClass::Unknown,
            confidence: Confidence::new(0.5).expect("valid"),
            evidence: Vec::new(),
            rule: None,
            delimiter: None,
            width_from,
        }
    }

    #[test]
    fn given_a_checksum_carved_before_a_sized_field_when_indexes_shift_then_width_from_follows_the_length() {
        let mut fields = vec![field(0, 4, None), field(4, 2, None), field(6, 3, Some(1))];
        let finding = ChecksumFinding {
            rule: ChecksumRule {
                algorithm: ChecksumAlgorithm::Sum { bits: 8 },
                start: 0,
                position: ChecksumPosition::Fixed,
                endianness: Endianness::Big,
            },
            width: 1,
            offset: 1,
            confidence: 0.9,
            evidence: Vec::new(),
            messages: Vec::new(),
        };
        carve_checksum(&mut fields, &finding).expect("carves");
        let sized = fields.iter().find(|field| field.offset == 6).expect("the sized field");
        let source = sized.width_from.expect("still sized");
        assert_eq!((fields[source].offset, fields[source].width), (4, 2));
    }
}
