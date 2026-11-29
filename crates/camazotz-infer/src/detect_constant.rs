//! Detector de constante: o campo tem os mesmos bytes em todas as mensagens do tipo.

use camazotz_spec::SemanticClass;

use crate::detect::{Candidate, FieldSamples, MIN_CONSTANT_SAMPLES};
use crate::framing::confidence_from_count;

pub(crate) fn detect(field: &FieldSamples<'_>) -> Option<Candidate> {
    let first = field.samples.first()?;
    if field.samples.iter().any(|sample| sample.bytes != first.bytes) {
        return None;
    }
    // Campo de largura aberta declara só a menor largura; o valor da constante não passa do que o campo ocupa.
    let value = &first.bytes[..first.bytes.len().min(field.width)];
    let count = field.samples.len();
    let weak = count < MIN_CONSTANT_SAMPLES;
    let mut evidence = vec![format!(
        "the same {} byte(s) in all {count} message(s)",
        value.len()
    )];
    if weak {
        evidence.push("seen in a single message: no variation to compare, so the constant is weak".to_string());
    }
    Some(Candidate {
        semantics: SemanticClass::Constant {
            value: value.to_vec(),
        },
        confidence: confidence_from_count(count),
        evidence,
        messages: field.evidence_messages(),
        rule: None,
        weak,
    })
}

#[cfg(test)]
mod tests {
    use camazotz_spec::Endianness;

    use super::*;
    use crate::detect::testing::{build, noise};

    #[test]
    fn given_the_same_bytes_in_every_message_when_detecting_then_the_field_is_a_constant() {
        let bytes = vec![vec![0x00, 0x2a]; 10];
        let lens = vec![8; 10];
        let field = build(&bytes, &lens, &[0; 10], Endianness::Big);
        let found = detect(&field).expect("constante");
        assert_eq!(
            found.semantics,
            SemanticClass::Constant {
                value: vec![0x00, 0x2a]
            }
        );
        assert!(found.confidence > 0.8);
        assert!(!found.weak);
    }

    #[test]
    fn given_a_single_message_when_detecting_then_the_constant_is_weak() {
        let bytes = vec![vec![7]];
        let field = build(&bytes, &[4], &[0], Endianness::Big);
        let found = detect(&field).expect("constante");
        assert!(found.weak);
        assert!(found.confidence < 0.3);
    }

    #[test]
    fn given_a_variable_width_field_with_identical_longer_samples_when_detecting_then_the_value_stays_within_the_width() {
        let bytes = vec![vec![1u8, 2, 3, 4]; 5];
        let mut field = build(&bytes, &[8; 5], &[0; 5], Endianness::Big);
        field.width = 1;
        field.variable = true;
        let found = detect(&field).expect("constante");
        assert_eq!(found.semantics, SemanticClass::Constant { value: vec![1] });
    }

    #[test]
    fn given_random_bytes_when_detecting_then_the_field_is_not_a_constant() {
        let mut next = noise(7);
        let bytes: Vec<Vec<u8>> = (0..30).map(|_| vec![next(), next()]).collect();
        let field = build(&bytes, &[8; 30], &[0; 30], Endianness::Big);
        assert!(detect(&field).is_none());
    }

    #[test]
    fn given_one_different_message_when_detecting_then_the_field_is_not_a_constant() {
        let mut bytes = vec![vec![1u8]; 9];
        bytes.push(vec![2]);
        let field = build(&bytes, &[4; 10], &[0; 10], Endianness::Big);
        assert!(detect(&field).is_none());
    }
}
