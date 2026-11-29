//! Detector de variantes: token delimitado que o tipo traz em poucas formas, a vazia entre elas.
//!
//! Um parâmetro opcional aparece com um caractere na maioria das mensagens e vazio em outras (o primeiro pedido
//! depois de um handshake, por exemplo). Tratá-lo como constante do valor mais comum rejeitaria a outra forma; a
//! classe guarda os valores observados.

use std::collections::BTreeSet;

use camazotz_spec::SemanticClass;

use crate::detect::{Candidate, FieldSamples};
use crate::framing::confidence_from_count;

/// Maior número de valores distintos aceito: mais que isso é texto livre, não um parâmetro opcional.
const MAX_DISTINCT: usize = 4;

pub(crate) fn detect(field: &FieldSamples<'_>) -> Option<Candidate> {
    if !field.variable || field.samples.iter().all(|sample| !sample.bytes.is_empty()) {
        return None;
    }
    let values: BTreeSet<&[u8]> = field.samples.iter().map(|sample| sample.bytes).collect();
    if !(2..=MAX_DISTINCT).contains(&values.len()) {
        return None;
    }
    let empty = field.samples.iter().filter(|sample| sample.bytes.is_empty()).count();
    let count = field.samples.len();
    Some(Candidate {
        semantics: SemanticClass::Variants {
            values: values.iter().map(|value| value.to_vec()).collect(),
        },
        confidence: confidence_from_count(count),
        evidence: vec![format!(
            "{} distinct value(s) in {count} message(s), empty in {empty} of them",
            values.len()
        )],
        messages: field.evidence_messages(),
        rule: None,
        weak: false,
    })
}

#[cfg(test)]
mod tests {
    use camazotz_spec::Endianness;

    use super::*;
    use crate::detect::testing::build;

    fn variable(bytes: &[Vec<u8>]) -> FieldSamples<'_> {
        let lens = vec![8; bytes.len()];
        let mut field = build(bytes, &lens, &vec![0; bytes.len()], Endianness::Big);
        field.variable = true;
        field
    }

    #[test]
    fn given_a_token_empty_in_some_messages_then_the_values_are_listed() {
        let mut bytes = vec![b"0".to_vec(); 9];
        bytes.insert(0, Vec::new());
        let found = detect(&variable(&bytes)).expect("variantes");
        assert_eq!(
            found.semantics,
            SemanticClass::Variants {
                values: vec![Vec::new(), b"0".to_vec()]
            }
        );
    }

    #[test]
    fn given_a_token_never_empty_then_it_is_not_variants() {
        let bytes = vec![b"0".to_vec(), b"1".to_vec(), b"0".to_vec()];
        assert!(detect(&variable(&bytes)).is_none());
    }

    #[test]
    fn given_a_token_empty_in_every_message_then_it_is_not_variants() {
        let bytes = vec![Vec::new(); 5];
        assert!(detect(&variable(&bytes)).is_none());
    }

    #[test]
    fn given_free_text_with_an_empty_sample_then_it_is_not_variants() {
        let bytes: Vec<Vec<u8>> = ["", "alpha", "beta", "gamma", "delta", "omega"]
            .iter()
            .map(|text| text.as_bytes().to_vec())
            .collect();
        assert!(detect(&variable(&bytes)).is_none());
    }

    #[test]
    fn given_a_fixed_width_field_then_it_is_not_variants() {
        let bytes = vec![vec![0u8], vec![1u8]];
        let mut field = variable(&bytes);
        field.variable = false;
        assert!(detect(&field).is_none());
    }
}
