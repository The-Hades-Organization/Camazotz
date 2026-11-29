//! Recálculo de checksum/CRC: roda depois de todos os outros campos dinâmicos, porque o valor cobre os bytes que eles
//! acabaram de escrever.

use camazotz_spec::ChecksumRule;

use crate::dynamic::{RuleError, Span};

/// Escreve em `message` o checksum que `rule` manda para o campo `target`.
pub(crate) fn recompute(rule: ChecksumRule, target: Span, message: &mut [u8]) -> Result<(), RuleError> {
    let start = rule
        .field_start(message.len(), target.width, target.offset)
        .ok_or(RuleError)?;
    let value = rule.expected(message, target.width, target.offset).ok_or(RuleError)?;
    message
        .get_mut(start..start + target.width)
        .ok_or(RuleError)?
        .copy_from_slice(&value);
    Ok(())
}

/// O campo do checksum em `message` bate com a regra. Mensagem que não comporta a regra não bate.
pub(crate) fn is_valid(rule: ChecksumRule, target: Span, message: &[u8]) -> bool {
    let Some(start) = rule.field_start(message.len(), target.width, target.offset) else {
        return false;
    };
    let expected = rule.expected(message, target.width, target.offset);
    expected.is_some_and(|value| message.get(start..start + target.width) == Some(value.as_slice()))
}

#[cfg(test)]
mod tests {
    use camazotz_spec::{ChecksumAlgorithm, ChecksumPosition, Endianness};

    use super::*;

    fn xor_at_end() -> ChecksumRule {
        ChecksumRule {
            algorithm: ChecksumAlgorithm::Xor,
            start: 0,
            position: ChecksumPosition::End,
            endianness: Endianness::Big,
        }
    }

    #[test]
    fn recompute_fills_the_last_byte_with_the_xor_of_the_rest() {
        let mut message = [0x01, 0x02, 0x04, 0x00];
        recompute(xor_at_end(), Span { offset: 3, width: 1 }, &mut message).expect("fits");
        assert_eq!(message, [0x01, 0x02, 0x04, 0x07]);
    }

    #[test]
    fn recompute_on_a_message_shorter_than_the_field_is_an_error() {
        let mut message = [0x01];
        assert_eq!(
            recompute(xor_at_end(), Span { offset: 0, width: 2 }, &mut message),
            Err(RuleError)
        );
    }

    #[test]
    fn is_valid_tells_a_right_checksum_from_a_wrong_one() {
        let target = Span { offset: 3, width: 1 };
        assert!(is_valid(xor_at_end(), target, &[0x01, 0x02, 0x04, 0x07]));
        assert!(!is_valid(xor_at_end(), target, &[0x01, 0x02, 0x04, 0x08]));
    }
}
