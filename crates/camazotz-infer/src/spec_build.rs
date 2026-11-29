//! Montagem da especificação a partir do encadeamento enquadramento, tipos, campos e detectores.

use std::collections::{BTreeMap, BTreeSet};

use camazotz_capture::Direction;
use camazotz_spec::{
    Confidence, Initiative, InitiativeBasis, MessageRole, MessageType, Protocol, SemanticClass, Spec, SpecError,
};

use crate::analyze::analyze;
use crate::detect::{DetectionAnalysis, detect_fields};
use crate::fields::{FieldAnalysis, infer_fields};
use crate::flow::Flow;
use crate::message_types::{InferredType, TypeAnalysis, infer_types};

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
/// Devolve erro se o resultado não passa na validação da especificação, para nunca entregar um arquivo que não se lê
/// de volta.
pub fn build_spec(
    protocol: Protocol,
    types: &TypeAnalysis,
    fields: &FieldAnalysis,
    detections: &DetectionAnalysis,
) -> Result<Spec, SpecError> {
    let mut spec = Spec::new(protocol);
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
        }
        spec.messages.push(message);
    }
    inherit_single_occurrence_classes(&mut spec, types)?;
    spec.validate()?;
    Ok(spec)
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
    )
}

/// Tipo irmão que empresta as classes: mesmo sentido e mesma chave, com mais de uma mensagem e o mesmo número de
/// campos (cabeçalho comum). Vence o que tem mais mensagens.
fn donor_of<'a>(spec: &'a Spec, types: &TypeAnalysis, index: usize) -> Option<&'a MessageType> {
    let own = &types.types[index];
    let key = own.type_key.as_ref()?;
    let fields = spec.messages[index].fields.len();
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
                && spec.messages[*other].fields.len() == fields
        })
        .max_by_key(|(_, kind)| kind.messages.len())
        .map(|(other, _)| &spec.messages[other])
}

/// Tipo visto uma vez não dá amostra para inferir regra: os campos dinâmicos herdam a classe da mesma posição nos
/// tipos com a mesma chave, e o resto fica constante, com confiança baixa.
fn inherit_single_occurrence_classes(spec: &mut Spec, types: &TypeAnalysis) -> Result<(), SpecError> {
    for (index, kind) in types.types.iter().enumerate() {
        if kind.messages.len() != 1 || kind.type_key.is_none() {
            continue;
        }
        let donor = donor_of(spec, types, index).cloned();
        for (position, field) in spec.messages[index].fields.iter_mut().enumerate() {
            let inherited = donor
                .as_ref()
                .and_then(|donor| donor.fields.get(position))
                .filter(|donor_field| is_dynamic(&donor_field.semantics));
            let confidence = match inherited {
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

/// O encadeamento inteiro sobre os fluxos de uma captura: enquadramento, tipos, campos, detectores e montagem.
pub fn infer_spec(protocol: Protocol, flows: &[Flow]) -> Result<Spec, SpecError> {
    let analyses = analyze(flows);
    let types = infer_types(flows, &analyses);
    let fields = infer_fields(flows, &analyses, &types);
    let detections = detect_fields(flows, &types, &fields);
    build_spec(protocol, &types, &fields, &detections)
}
