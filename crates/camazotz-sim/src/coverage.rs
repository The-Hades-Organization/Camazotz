//! Cobertura: aplica a especificação a uma captura nova (mensagens já separadas) e mede quantas mensagens ela
//! explica. Uma mensagem é explicada quando algum tipo casa com ela e todos os campos ficam dentro das regras.

use camazotz_spec::{Direction, MessageType, Spec};
use serde::Serialize;

use crate::diff::percent;
use crate::diff_rules::{CounterTracker, MESSAGE_FIELD, RuleViolation, match_type, rule_violations, to_hex};

/// Bytes mostrados de uma mensagem não explicada; o resto fica só no tamanho.
const PREVIEW_BYTES: usize = 32;

/// Uma mensagem da captura, já separada e com o sentido.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedMessage {
    pub direction: Direction,
    pub bytes: Vec<u8>,
}

/// Por que a especificação não explica a mensagem.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum UnexplainedReason {
    /// Nenhum tipo da especificação casa com a mensagem.
    NoMatchingType,
    /// O tipo casa, mas campos ficam fora das regras.
    FieldsOutsideRules {
        message_type: String,
        violations: Vec<FieldViolation>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FieldViolation {
    pub field: String,
    pub reason: String,
}

impl From<RuleViolation> for FieldViolation {
    fn from(violation: RuleViolation) -> Self {
        Self {
            field: violation.field,
            reason: violation.reason,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UnexplainedMessage {
    /// Posição da mensagem na captura.
    pub index: usize,
    pub direction: Direction,
    /// Tamanho total, em bytes.
    pub length: usize,
    /// Início da mensagem em hexadecimal.
    pub preview: String,
    pub reason: UnexplainedReason,
}

/// Quantas mensagens cada tipo explicou.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TypeCoverage {
    pub message_type: String,
    pub messages: usize,
}

/// Resultado da cobertura, serializável em JSON.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CoverageReport {
    pub total: usize,
    pub explained: usize,
    /// Porcentagem de mensagens explicadas; ausente quando a captura está vazia.
    pub explained_percent: Option<f64>,
    pub by_type: Vec<TypeCoverage>,
    pub unexplained: Vec<UnexplainedMessage>,
}

impl CoverageReport {
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }
}

/// Violações das regras dos campos, medidas no layout desta mensagem: campos de largura variável mudam o lugar dos
/// seguintes, e uma mensagem que não cabe nos campos do tipo é uma violação.
fn layout_violations(message_type: &MessageType, bytes: &[u8], counters: &mut CounterTracker) -> Vec<RuleViolation> {
    match message_type.resolved_layout(bytes) {
        Some(resolved) => rule_violations(&resolved, bytes, counters),
        None => vec![RuleViolation {
            field: MESSAGE_FIELD.to_string(),
            reason: "message does not fit the field layout of the type".to_string(),
        }],
    }
}

/// Mede quantas mensagens da captura a especificação explica. Os contadores são seguidos na ordem da captura.
pub fn measure_coverage(spec: &Spec, messages: &[CapturedMessage]) -> CoverageReport {
    let mut counters = CounterTracker::default();
    let mut by_type: Vec<TypeCoverage> = Vec::new();
    let mut unexplained = Vec::new();
    for (index, message) in messages.iter().enumerate() {
        let reason = match match_type(spec, message.direction, None, &message.bytes) {
            None => Some(UnexplainedReason::NoMatchingType),
            Some(message_type) => {
                let violations = layout_violations(message_type, &message.bytes, &mut counters);
                if violations.is_empty() {
                    match by_type.iter_mut().find(|entry| entry.message_type == message_type.id) {
                        Some(entry) => entry.messages += 1,
                        None => by_type.push(TypeCoverage {
                            message_type: message_type.id.clone(),
                            messages: 1,
                        }),
                    }
                    None
                } else {
                    Some(UnexplainedReason::FieldsOutsideRules {
                        message_type: message_type.id.clone(),
                        violations: violations.into_iter().map(FieldViolation::from).collect(),
                    })
                }
            }
        };
        if let Some(reason) = reason {
            unexplained.push(UnexplainedMessage {
                index,
                direction: message.direction,
                length: message.bytes.len(),
                preview: to_hex(&message.bytes[..message.bytes.len().min(PREVIEW_BYTES)]),
                reason,
            });
        }
    }
    let total = messages.len();
    let explained = total - unexplained.len();
    CoverageReport {
        total,
        explained,
        explained_percent: percent(explained, total),
        by_type,
        unexplained,
    }
}
