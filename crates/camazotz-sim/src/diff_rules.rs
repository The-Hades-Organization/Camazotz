//! Regras de comparação e de casamento compartilhadas por `diff`, cobertura e teste de aceitação: achar o tipo de uma
//! mensagem na especificação e checar cada campo pela regra da sua classe.

use std::collections::HashMap;

use camazotz_spec::{
    ChecksumRule, Direction, Endianness, Field, FieldRule, MessageRole, MessageType, SemanticClass, Spec,
};

use crate::checksum;
use crate::dynamic::Span;

/// Nome reservado para a divergência de tamanho total da mensagem (não é um campo da especificação).
pub const LENGTH_FIELD: &str = "<length>";
/// Nome reservado para a divergência entre tipos casados ou para mensagens que nenhum tipo explica.
pub const MESSAGE_FIELD: &str = "<message>";
/// Nome reservado para resposta que falta (silêncio ou conexão fechada) de um lado só.
pub const RESPONSE_FIELD: &str = "<response>";

/// Lê o campo como inteiro sem sinal; `None` quando a mensagem é curta demais ou o campo passa de 64 bits.
pub fn field_value(bytes: &[u8], offset: usize, width: usize, endianness: Endianness) -> Option<u64> {
    if width == 0 || width > 8 {
        return None;
    }
    let end = offset.checked_add(width)?;
    let slice = bytes.get(offset..end)?;
    let value = match endianness {
        Endianness::Big => slice.iter().fold(0u64, |acc, byte| (acc << 8) | u64::from(*byte)),
        Endianness::Little => slice.iter().rev().fold(0u64, |acc, byte| (acc << 8) | u64::from(*byte)),
    };
    Some(value)
}

pub fn field_bytes<'a>(bytes: &'a [u8], field: &Field) -> Option<&'a [u8]> {
    bytes.get(field.offset..field.offset.checked_add(field.width)?)
}

/// O tipo casa com a mensagem pelo opcode (com máscara, se houver).
fn opcode_matches(message_type: &MessageType, bytes: &[u8]) -> Option<bool> {
    let opcode = message_type.opcode?;
    let Some(value) = field_value(bytes, opcode.offset, opcode.width, opcode.endianness) else {
        return Some(false);
    };
    Some(value & opcode.mask.unwrap_or(u64::MAX) == opcode.value)
}

/// O tipo casa com a mensagem pela chave textual do cabeçalho.
fn type_key_matches(message_type: &MessageType, bytes: &[u8]) -> Option<bool> {
    message_type.type_key.as_ref().map(|key| key.matches(bytes))
}

/// Tipos sem opcode nem chave textual só casam pelos campos constantes; sem nenhum campo constante, não há como distinguir e não casam.
fn constants_match(message_type: &MessageType, bytes: &[u8]) -> bool {
    let mut seen = false;
    for field in &message_type.fields {
        if let SemanticClass::Constant { value } = &field.semantics {
            seen = true;
            if field_bytes(bytes, field) != Some(value.as_slice()) {
                return false;
            }
        }
    }
    seen
}

/// Acha o tipo que explica a mensagem entre os do sentido e papel dados. Entre vários candidatos, prefere o que passa
/// em todas as regras de campo; sem nenhum, fica o primeiro candidato (a mensagem é do tipo, mas fora da regra).
pub fn match_type<'a>(
    spec: &'a Spec,
    direction: Direction,
    role: Option<MessageRole>,
    bytes: &[u8],
) -> Option<&'a MessageType> {
    let candidates: Vec<&MessageType> = spec
        .messages
        .iter()
        .filter(|message_type| message_type.direction == direction)
        .filter(|message_type| role.is_none_or(|wanted| message_type.role == wanted))
        .filter(|message_type| match opcode_matches(message_type, bytes) {
            Some(matched) => matched,
            None => type_key_matches(message_type, bytes).unwrap_or_else(|| constants_match(message_type, bytes)),
        })
        .collect();
    candidates
        .iter()
        .copied()
        .find(|message_type| {
            message_type
                .resolved_layout(bytes)
                .is_some_and(|layout| rule_violations(&layout, bytes, &mut CounterTracker::default()).is_empty())
        })
        .or_else(|| candidates.first().copied())
}

/// Último valor visto de cada contador, por tipo e campo, para checar que cresce de uma mensagem para a próxima.
#[derive(Debug, Clone, Default)]
pub struct CounterTracker {
    last: HashMap<(String, String), u64>,
}

impl CounterTracker {
    /// Registra o valor e diz se ele avança em relação ao anterior. O primeiro valor sempre avança; a volta ao início
    /// depois de passar da metade da faixa do campo conta como estouro, não como retrocesso.
    fn advance(&mut self, message_type: &str, field: &Field, value: u64) -> bool {
        let key = (message_type.to_string(), field.name.clone());
        let previous = self.last.insert(key, value);
        let Some(previous) = previous else {
            return true;
        };
        if value > previous {
            return true;
        }
        let half_range = if field.width >= 8 {
            u64::MAX / 2
        } else {
            (1u64 << (field.width * 8)) / 2
        };
        value < previous && previous - value > half_range
    }
}

impl CounterTracker {
    /// Registra o valor e devolve o passo em relação ao anterior do mesmo tipo e campo, módulo a faixa do campo;
    /// `None` no primeiro valor, que ainda não tem referência.
    pub fn step(&mut self, message_type: &str, field: &Field, value: u64) -> Option<u64> {
        let previous = self
            .last
            .insert((message_type.to_string(), field.name.clone()), value)?;
        let step = value.wrapping_sub(previous);
        Some(if field.width >= 8 {
            step
        } else {
            step & ((1u64 << (field.width * 8)) - 1)
        })
    }
}

/// Menor largura em que um campo todo em dígitos ASCII é lido como decimal em texto (e não como binário).
const MIN_DECIMAL_TEXT_WIDTH: usize = 3;

/// O campo lido como decimal ASCII de largura fixa; `None` quando é curto demais ou tem outro byte além de dígitos.
fn decimal_text(bytes: &[u8], field: &Field) -> Option<u64> {
    if field.width < MIN_DECIMAL_TEXT_WIDTH || field.width > 19 {
        return None;
    }
    field_bytes(bytes, field)?.iter().try_fold(0u64, |acc, byte| {
        byte.is_ascii_digit().then(|| acc * 10 + u64::from(byte - b'0'))
    })
}

/// Checa o tamanho pela regra: o valor é o tamanho da mensagem, o dela a partir do campo, ou o de um trecho que cabe
/// depois do campo.
fn size_holds(field: &Field, bytes: &[u8]) -> bool {
    let Some(value) =
        decimal_text(bytes, field).or_else(|| field_value(bytes, field.offset, field.width, field.endianness))
    else {
        return false;
    };
    let Ok(value) = usize::try_from(value) else {
        return false;
    };
    let length = bytes.len();
    let after_field = length.saturating_sub(field.offset.saturating_add(field.width));
    value == length || value == length.saturating_sub(field.offset) || value <= after_field
}

/// Por que um campo ficou fora da regra da sua classe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleViolation {
    pub field: String,
    pub reason: String,
}

/// Checa um campo pela regra da própria classe, olhando só essa mensagem (mais o estado dos contadores). Devolve o
/// motivo da violação. Campo desconhecido e texto não têm regra; contador no primeiro valor avança.
pub fn check_field(
    message_type_id: &str,
    field: &Field,
    bytes: &[u8],
    counters: &mut CounterTracker,
) -> Option<String> {
    let Some(raw) = field_bytes(bytes, field) else {
        return Some("message too short for the field".to_string());
    };
    let value = || field_value(bytes, field.offset, field.width, field.endianness);
    match &field.semantics {
        SemanticClass::Constant { value: expected } if raw != expected.as_slice() => {
            Some("differs from the constant".to_string())
        }
        SemanticClass::Enumeration { values } if !value().is_some_and(|found| values.contains(&found)) => {
            Some("value outside the enumeration".to_string())
        }
        SemanticClass::Size if !size_holds(field, bytes) => Some("does not match the message length".to_string()),
        SemanticClass::Checksum => match field.rule {
            Some(FieldRule::Checksum(rule)) if !checksum_holds(rule, field, bytes) => {
                Some("does not match the checksum rule".to_string())
            }
            _ => None,
        },
        SemanticClass::Counter if !value().is_some_and(|found| counters.advance(message_type_id, field, found)) => {
            Some("does not advance".to_string())
        }
        _ => None,
    }
}

fn checksum_holds(rule: ChecksumRule, field: &Field, bytes: &[u8]) -> bool {
    let target = Span {
        offset: field.offset,
        width: field.width,
    };
    checksum::is_valid(rule, target, bytes)
}

/// Campos da mensagem que violam a regra da própria classe.
pub fn rule_violations(message_type: &MessageType, bytes: &[u8], counters: &mut CounterTracker) -> Vec<RuleViolation> {
    message_type
        .fields
        .iter()
        .filter_map(|field| {
            check_field(&message_type.id, field, bytes, counters).map(|reason| RuleViolation {
                field: field.name.clone(),
                reason,
            })
        })
        .collect()
}

/// Valores em hexadecimal minúsculo, o mesmo formato da especificação.
pub fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use camazotz_spec::{ChecksumAlgorithm, ChecksumPosition, Confidence};

    use super::*;

    fn xor_field() -> Field {
        Field {
            name: "check".to_owned(),
            offset: 3,
            width: 1,
            endianness: Endianness::Big,
            semantics: SemanticClass::Checksum,
            confidence: Confidence::new(1.0).unwrap(),
            evidence: Vec::new(),
            rule: Some(FieldRule::Checksum(ChecksumRule {
                algorithm: ChecksumAlgorithm::Xor,
                start: 0,
                position: ChecksumPosition::End,
                endianness: Endianness::Big,
            })),
            delimiter: None,
            width_from: None,
        }
    }

    fn check(bytes: &[u8]) -> Option<String> {
        check_field("t", &xor_field(), bytes, &mut CounterTracker::default())
    }

    #[test]
    fn checksum_that_follows_the_rule_has_no_violation() {
        assert_eq!(check(&[0x01, 0x02, 0x04, 0x07]), None);
    }

    #[test]
    fn checksum_that_breaks_the_rule_is_reported() {
        assert_eq!(
            check(&[0x01, 0x02, 0x04, 0x08]).as_deref(),
            Some("does not match the checksum rule")
        );
    }
}
