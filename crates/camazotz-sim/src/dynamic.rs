//! Campos dinâmicos do v0.1.0 (tamanho e contador): regra inferida das gravações e recálculo na resposta.

use camazotz_spec::{MessageType, SemanticClass};

use crate::wire::Place;

/// Como um campo dinâmico é recalculado.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rule {
    /// Valor = tamanho total da mensagem menos `delta`. O `delta` absorve o que o campo não conta (o cabeçalho, ou o
    /// próprio campo).
    Size { place: Place, delta: i64 },
    /// Valor = `start + step * n`, com `n` mensagens do tipo já emitidas na sessão, dentro da largura do campo.
    Counter { place: Place, start: u64, step: u64 },
}

/// A regra não pôde ser aplicada a esta mensagem (valor fora da largura, campo fora da mensagem).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuleError;

fn place_of(field: &camazotz_spec::Field) -> Place {
    Place {
        offset: field.offset,
        width: field.width,
        endianness: field.endianness,
    }
}

/// Posições dos campos de tamanho e contador do tipo, para ignorá-los ao comparar pedidos.
pub fn dynamic_places(message: &MessageType) -> Vec<Place> {
    message
        .fields
        .iter()
        .filter(|field| matches!(field.semantics, SemanticClass::Size | SemanticClass::Counter))
        .map(place_of)
        .collect()
}

/// Infere as regras olhando as mensagens gravadas do tipo, em ordem. Só lê as amostras; quem confere se a regra
/// reproduz as gravações é o plano. Campo que a amostra não cobre fica sem regra e segue como gravado.
pub fn derive_rules(message: &MessageType, samples: &[&[u8]]) -> Vec<Rule> {
    let Some(first) = samples.first() else {
        return Vec::new();
    };
    let mut rules = Vec::new();
    for field in &message.fields {
        let place = place_of(field);
        let Some(start) = place.read(first) else { continue };
        match field.semantics {
            SemanticClass::Size => {
                let (Ok(total), Ok(value)) = (i64::try_from(first.len()), i64::try_from(start)) else {
                    continue;
                };
                rules.push(Rule::Size {
                    place,
                    delta: total - value,
                });
            }
            SemanticClass::Counter => {
                let step = samples
                    .get(1)
                    .and_then(|second| place.read(second))
                    .map_or(1, |next| next.wrapping_sub(start) & place.max_value());
                rules.push(Rule::Counter { place, start, step });
            }
            _ => {}
        }
    }
    rules
}

/// Recalcula na própria mensagem os campos regidos por `rules`. `emitted` é quantas mensagens do tipo a sessão já
/// emitiu. Em erro a mensagem pode ter ficado pela metade: o chamador descarta.
pub fn apply_rules(rules: &[Rule], message: &mut [u8], emitted: u64) -> Result<(), RuleError> {
    for rule in rules {
        let (place, value) = match *rule {
            Rule::Size { place, delta } => {
                let total = i64::try_from(message.len()).map_err(|_| RuleError)?;
                let value = u64::try_from(total - delta).map_err(|_| RuleError)?;
                (place, value)
            }
            Rule::Counter { place, start, step } => (
                place,
                start.wrapping_add(step.wrapping_mul(emitted)) & place.max_value(),
            ),
        };
        if !place.write(message, value) {
            return Err(RuleError);
        }
    }
    Ok(())
}

/// Igualdade de duas mensagens ignorando os bytes dos campos em `places`.
pub fn equal_outside(places: &[Place], left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let ignored = |index: usize| {
        places
            .iter()
            .any(|place| place.end().is_some_and(|end| (place.offset..end).contains(&index)))
    };
    left.iter()
        .zip(right)
        .enumerate()
        .all(|(index, (a, b))| a == b || ignored(index))
}

#[cfg(test)]
mod tests {
    use camazotz_spec::{Confidence, Direction, Endianness, Field, MessageRole};

    use super::*;

    fn field(name: &str, offset: usize, width: usize, semantics: SemanticClass) -> Field {
        Field {
            name: name.to_owned(),
            offset,
            width,
            endianness: Endianness::Big,
            semantics,
            confidence: Confidence::new(0.9).unwrap(),
            evidence: Vec::new(),
            rule: None,
        }
    }

    fn message(fields: Vec<Field>) -> MessageType {
        MessageType {
            id: "t".to_owned(),
            opcode: None,
            type_key: None,
            direction: Direction::DeviceToClient,
            role: MessageRole::Response,
            responds_to: None,
            fidelity: None,
            fields,
        }
    }

    #[test]
    fn size_rule_tracks_the_message_length() {
        let ty = message(vec![field("len", 1, 2, SemanticClass::Size)]);
        // O campo conta o que vem depois dele: tamanho total menos 3.
        let sample = [0x81, 0x00, 0x02, 0xaa, 0xbb];
        let rules = derive_rules(&ty, &[&sample]);
        let mut longer = vec![0x81, 0x00, 0x00, 1, 2, 3, 4];
        apply_rules(&rules, &mut longer, 0).unwrap();
        assert_eq!(longer, [0x81, 0x00, 0x04, 1, 2, 3, 4]);
    }

    #[test]
    fn counter_rule_follows_the_recorded_step() {
        let ty = message(vec![field("seq", 0, 1, SemanticClass::Counter)]);
        let rules = derive_rules(&ty, &[&[10, 0], &[12, 0]]);
        let mut message = [0u8, 0];
        apply_rules(&rules, &mut message, 3).unwrap();
        assert_eq!(message[0], 16);
    }

    #[test]
    fn counter_with_one_sample_steps_by_one() {
        let ty = message(vec![field("seq", 0, 1, SemanticClass::Counter)]);
        let rules = derive_rules(&ty, &[&[5]]);
        let mut message = [0u8];
        apply_rules(&rules, &mut message, 2).unwrap();
        assert_eq!(message[0], 7);
    }

    #[test]
    fn counter_wraps_inside_its_width() {
        let ty = message(vec![field("seq", 0, 1, SemanticClass::Counter)]);
        let rules = derive_rules(&ty, &[&[254], &[255]]);
        let mut message = [0u8];
        apply_rules(&rules, &mut message, 2).unwrap();
        assert_eq!(message[0], 0);
    }

    #[test]
    fn size_that_does_not_fit_the_width_is_an_error() {
        let ty = message(vec![field("len", 0, 1, SemanticClass::Size)]);
        let rules = derive_rules(&ty, &[&[1, 0]]);
        let mut huge = vec![0u8; 400];
        assert_eq!(apply_rules(&rules, &mut huge, 0), Err(RuleError));
    }

    #[test]
    fn a_field_the_sample_does_not_cover_has_no_rule() {
        let ty = message(vec![field("seq", 4, 1, SemanticClass::Counter)]);
        assert!(derive_rules(&ty, &[&[1, 2]]).is_empty());
    }

    #[test]
    fn equal_outside_ignores_only_the_listed_places() {
        let ty = message(vec![field("seq", 1, 1, SemanticClass::Counter)]);
        let places = dynamic_places(&ty);
        assert!(equal_outside(&places, &[1, 2, 3], &[1, 9, 3]));
        assert!(!equal_outside(&places, &[1, 2, 3], &[1, 2, 4]));
        assert!(!equal_outside(&places, &[1, 2], &[1, 2, 3]));
    }
}
