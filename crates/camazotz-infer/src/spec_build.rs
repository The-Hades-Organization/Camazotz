//! Montagem da especificação a partir do encadeamento enquadramento, tipos, campos e detectores.

use camazotz_spec::{Confidence, Protocol, SemanticClass, Spec, SpecError};

use crate::analyze::analyze;
use crate::detect::{DetectionAnalysis, detect_fields};
use crate::fields::{FieldAnalysis, infer_fields};
use crate::flow::Flow;
use crate::message_types::{TypeAnalysis, infer_types};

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
    for kind in &types.types {
        let mut message = kind.to_message_type();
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
    spec.validate()?;
    Ok(spec)
}

/// O encadeamento inteiro sobre os fluxos de uma captura: enquadramento, tipos, campos, detectores e montagem.
pub fn infer_spec(protocol: Protocol, flows: &[Flow]) -> Result<Spec, SpecError> {
    let analyses = analyze(flows);
    let types = infer_types(flows, &analyses);
    let fields = infer_fields(flows, &analyses, &types);
    let detections = detect_fields(flows, &types, &fields);
    build_spec(protocol, &types, &fields, &detections)
}
