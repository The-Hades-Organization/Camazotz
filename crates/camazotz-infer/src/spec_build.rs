//! Montagem da especificação a partir do encadeamento enquadramento, tipos, campos e detectores.

use std::collections::{BTreeMap, BTreeSet};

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

/// Iniciativa de cada tipo de resposta do dispositivo, quando a captura mostra evidência: o tipo aparece sem pedido
/// pendente (nenhum pareamento o liga a um pedido) em mais de uma ocasião, ou é a primeira mensagem do dispositivo
/// na sessão e nenhum pedido a precede. A evidência são os índices das mensagens sem pedido.
fn initiatives(types: &TypeAnalysis) -> BTreeMap<&str, Initiative> {
    let answered: BTreeSet<usize> = types
        .types
        .iter()
        .filter_map(|kind| kind.responds_to.as_ref())
        .flat_map(|pairing| pairing.pairs.iter().map(|(_, response)| *response))
        .collect();
    let mut first_of_session: BTreeMap<_, usize> = BTreeMap::new();
    for (index, message) in types.messages.iter().enumerate() {
        if message.direction == Direction::FromDevice {
            first_of_session.entry(message.session).or_insert(index);
        }
    }
    let first_messages: BTreeSet<usize> = first_of_session.into_values().collect();

    let mut found = BTreeMap::new();
    for kind in &types.types {
        if kind.role != MessageRole::Response || kind.direction != Direction::FromDevice {
            continue;
        }
        if let Some(initiative) = initiative_of(kind, &answered, &first_messages) {
            found.insert(kind.id.as_str(), initiative);
        }
    }
    found
}

fn initiative_of(
    kind: &InferredType,
    answered: &BTreeSet<usize>,
    first_messages: &BTreeSet<usize>,
) -> Option<Initiative> {
    let unsolicited: Vec<usize> = kind
        .messages
        .iter()
        .copied()
        .filter(|message| !answered.contains(message))
        .collect();
    if unsolicited.len() * MIN_UNSOLICITED_RATIO < kind.messages.len() {
        return None;
    }
    let basis = if unsolicited.len() >= MIN_UNSOLICITED_OCCURRENCES {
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
    let mut spec = Spec::new(protocol);
    spec.states = states;
    let initiatives = initiatives(types);
    for kind in &types.types {
        let mut message = kind.to_message_type();
        message.initiative = initiatives.get(kind.id.as_str()).cloned();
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
    });
    carved.sort_by_key(|field| field.offset);
    for (index, field) in carved.iter_mut().enumerate() {
        field.name = format!("field_{index:02}");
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
    let spec = crate::data::with_data(spec, flows, &types, None)?;
    crate::selector::with_selectors(spec, flows, &types)
}
