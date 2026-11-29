//! Detector de enumeração: poucos valores distintos, cada um recorrente, e a lista observada.
//!
//! Vale para larguras de 1 a 8 bytes. O que separa enumeração de campo aleatório é a recorrência: com N amostras e
//! D valores distintos, exige-se `N >= REPEATS * D`, então um byte aleatório (que repete pouco) não passa.

use std::collections::BTreeMap;

use camazotz_spec::SemanticClass;

use crate::detect::{Candidate, FieldSamples, MAX_NUMERIC_WIDTH};
use crate::framing::confidence_from_count;

/// Maior número de valores distintos aceito.
const MAX_DISTINCT: usize = 16;

/// Cada valor distinto precisa aparecer, em média, pelo menos esta quantidade de vezes.
const REPEATS: usize = 3;

/// Mínimo de amostras.
const MIN_SAMPLES: usize = 8;

pub(crate) fn detect(field: &FieldSamples<'_>) -> Option<Candidate> {
    if field.variable || field.width > MAX_NUMERIC_WIDTH || field.samples.len() < MIN_SAMPLES {
        return None;
    }
    let values = field.values()?;
    let mut counts: BTreeMap<u64, usize> = BTreeMap::new();
    for value in &values {
        *counts.entry(*value).or_default() += 1;
    }
    let distinct = counts.len();
    // Um valor só é constante, não enumeração.
    if !(2..=MAX_DISTINCT).contains(&distinct) || values.len() < REPEATS * distinct {
        return None;
    }
    let recurrence = 1.0 - distinct as f32 / values.len() as f32;
    let confidence = confidence_from_count(values.len()) * recurrence;
    let listed: Vec<String> = counts
        .iter()
        .map(|(value, count)| format!("{value:#x} x{count}"))
        .collect();
    Some(Candidate {
        semantics: SemanticClass::Enumeration {
            values: counts.keys().copied().collect(),
        },
        confidence,
        evidence: vec![format!(
            "{distinct} distinct value(s) in {} message(s): {}",
            values.len(),
            listed.join(", ")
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
    use crate::detect::testing::{build, noise, numeric};

    #[test]
    fn given_a_few_recurring_values_when_detecting_then_the_field_is_an_enumeration_with_the_list() {
        let values: Vec<(u64, usize)> = (0..30).map(|index| ([3u64, 1, 16][index % 3], 8)).collect();
        let (bytes, lens) = numeric(2, Endianness::Big, &values);
        let field = build(&bytes, &lens, &[0; 30], Endianness::Big);
        let found = detect(&field).expect("enumeração");
        assert_eq!(found.semantics, SemanticClass::Enumeration { values: vec![1, 3, 16] });
    }

    #[test]
    fn given_random_bytes_when_detecting_then_the_field_is_not_an_enumeration() {
        let mut next = noise(5);
        let values: Vec<(u64, usize)> = (0..200).map(|_| (u64::from(next()), 8)).collect();
        let (bytes, lens) = numeric(1, Endianness::Big, &values);
        let field = build(&bytes, &lens, &[0; 200], Endianness::Big);
        assert!(detect(&field).is_none());
    }

    #[test]
    fn given_random_bytes_in_a_few_messages_when_detecting_then_the_field_is_not_an_enumeration() {
        let mut next = noise(9);
        let values: Vec<(u64, usize)> = (0..10).map(|_| (u64::from(next()), 8)).collect();
        let (bytes, lens) = numeric(1, Endianness::Big, &values);
        let field = build(&bytes, &lens, &[0; 10], Endianness::Big);
        assert!(detect(&field).is_none());
    }

    #[test]
    fn given_a_single_value_when_detecting_then_the_field_is_not_an_enumeration() {
        let (bytes, lens) = numeric(1, Endianness::Big, &vec![(4, 8); 20]);
        let field = build(&bytes, &lens, &[0; 20], Endianness::Big);
        assert!(detect(&field).is_none());
    }

    #[test]
    fn given_values_that_never_repeat_when_detecting_then_the_field_is_not_an_enumeration() {
        let values: Vec<(u64, usize)> = (0..12).map(|index| (index as u64, 8)).collect();
        let (bytes, lens) = numeric(1, Endianness::Big, &values);
        let field = build(&bytes, &lens, &[0; 12], Endianness::Big);
        assert!(detect(&field).is_none());
    }
}
