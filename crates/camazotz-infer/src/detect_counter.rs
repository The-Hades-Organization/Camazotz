//! Detector de contador: o valor cresce a cada mensagem dentro da sessão (e do sentido, que é o do tipo).
//!
//! Um contador de sessão costuma passar por mensagens de tipos diferentes, e cada tipo só vê parte da sequência.
//! Por isso o detector olha primeiro a sequência da família (mesma posição, largura e ordem dos bytes em todos os
//! tipos do sentido) e, se ela não for um contador, a do próprio tipo.
//!
//! Aceita quando, em cada sessão, todo valor é maior que o anterior, exceto na volta do contador (wrap), que leva o
//! valor de perto do máximo observado para perto de zero. Uma volta por pelo menos três incrementos: um campo que
//! alterna entre poucos valores é enumeração, não contador.

use std::collections::BTreeMap;

use camazotz_capture::SessionId;
use camazotz_spec::SemanticClass;

use crate::detect::{Candidate, CounterRule, DetectedRule, FamilyValue, FieldSamples, MAX_NUMERIC_WIDTH};
use crate::framing::confidence_from_count;

/// Mínimo de incrementos observados (somando as sessões).
const MIN_STEPS: usize = 6;

/// Pelo menos esta quantidade de incrementos por volta do contador.
const MIN_STEPS_PER_WRAP: usize = 3;

/// Parcela dos incrementos com o mesmo passo para o passo contar como regular.
const REGULAR_STEP_SHARE: f32 = 0.8;

/// Fator da confiança quando o passo varia (outro tipo de mensagem também incrementa, ou o campo é um relógio).
const IRREGULAR_STEP_FACTOR: f32 = 0.6;

struct Analysis {
    steps: Vec<u64>,
    wraps: usize,
    max_value: u64,
}

/// Percorre as sequências por sessão; `None` se alguma não é crescente. Uma queda só vale como volta do contador se
/// leva o valor da metade alta do intervalo observado para a baixa.
fn analyse(values: &[FamilyValue]) -> Option<Analysis> {
    let mut by_session: BTreeMap<SessionId, Vec<u64>> = BTreeMap::new();
    for entry in values {
        by_session.entry(entry.session).or_default().push(entry.value);
    }
    let max_value = values.iter().map(|entry| entry.value).max()?;
    let mut steps = Vec::new();
    let mut wraps = 0;
    for sequence in by_session.values() {
        for pair in sequence.windows(2) {
            let (before, after) = (pair[0], pair[1]);
            if after > before {
                steps.push(after - before);
            } else if u128::from(before) * 2 > u128::from(max_value) && u128::from(after) * 2 <= u128::from(max_value) {
                wraps += 1;
            } else {
                return None;
            }
        }
    }
    Some(Analysis {
        steps,
        wraps,
        max_value,
    })
}

fn most_common(steps: &[u64]) -> Option<(u64, usize)> {
    let mut counts: BTreeMap<u64, usize> = BTreeMap::new();
    for step in steps {
        *counts.entry(*step).or_default() += 1;
    }
    counts
        .into_iter()
        .max_by_key(|(step, count)| (*count, std::cmp::Reverse(*step)))
}

fn evaluate(values: &[FamilyValue]) -> Option<(CounterRule, f32, Vec<String>)> {
    let analysis = analyse(values)?;
    if analysis.steps.len() < MIN_STEPS || analysis.wraps * MIN_STEPS_PER_WRAP > analysis.steps.len() {
        return None;
    }
    let (step, hits) = most_common(&analysis.steps)?;
    let regular = hits as f32 >= REGULAR_STEP_SHARE * analysis.steps.len() as f32;
    let mut confidence = confidence_from_count(analysis.steps.len());
    let mut evidence = vec![format!(
        "{} increment(s) across {} value(s), never going down{}",
        analysis.steps.len(),
        values.len(),
        if analysis.wraps > 0 {
            format!(" except {} wrap(s) near {}", analysis.wraps, analysis.max_value)
        } else {
            String::new()
        }
    )];
    if regular {
        evidence.push(format!(
            "step {step} in {hits} of {} increment(s)",
            analysis.steps.len()
        ));
    } else {
        confidence *= IRREGULAR_STEP_FACTOR;
        evidence.push(format!(
            "the step varies (most common {step}, in {hits} of {}): other message kinds may share the counter",
            analysis.steps.len()
        ));
    }
    let rule = CounterRule {
        step: regular.then_some(step),
        wrap: (analysis.wraps > 0).then(|| analysis.max_value.saturating_add(1)),
        shared_across_types: false,
    };
    Some((rule, confidence, evidence))
}

pub(crate) fn detect(field: &FieldSamples<'_>) -> Option<Candidate> {
    if field.variable || field.width > MAX_NUMERIC_WIDTH {
        return None;
    }
    let own: Vec<FamilyValue> = field
        .samples
        .iter()
        .filter_map(|sample| {
            Some(FamilyValue {
                message: sample.message,
                session: sample.session,
                value: sample.value(field.endianness)?,
            })
        })
        .collect();
    let (rule, confidence, mut evidence, shared) = match evaluate(&field.family) {
        Some((rule, confidence, evidence)) if field.family.len() > own.len() => (rule, confidence, evidence, true),
        _ => {
            let (rule, confidence, evidence) = evaluate(&own)?;
            (rule, confidence, evidence, false)
        }
    };
    if shared {
        evidence.push("the sequence runs through the messages of several types".to_string());
    }
    Some(Candidate {
        semantics: SemanticClass::Counter,
        confidence,
        evidence,
        messages: field.evidence_messages(),
        rule: Some(DetectedRule::Counter(CounterRule {
            shared_across_types: shared,
            ..rule
        })),
        weak: false,
    })
}

#[cfg(test)]
mod tests {
    use camazotz_spec::Endianness;

    use super::*;
    use crate::detect::testing::{build, noise, numeric};

    fn counter_values(count: usize, step: u64, modulus: Option<u64>) -> Vec<(u64, usize)> {
        (0..count)
            .map(|index| {
                let raw = 1 + index as u64 * step;
                (modulus.map_or(raw, |wrap| raw % wrap), 8)
            })
            .collect()
    }

    #[test]
    fn given_values_growing_by_one_when_detecting_then_the_field_is_a_counter_with_step_one() {
        let (bytes, lens) = numeric(2, Endianness::Big, &counter_values(20, 1, None));
        let field = build(&bytes, &lens, &[0; 20], Endianness::Big);
        let found = detect(&field).expect("contador");
        assert_eq!(found.semantics, SemanticClass::Counter);
        let Some(DetectedRule::Counter(rule)) = found.rule else {
            panic!("regra de contador esperada");
        };
        assert_eq!(rule.step, Some(1));
        assert_eq!(rule.wrap, None);
    }

    #[test]
    fn given_a_counter_that_wraps_when_detecting_then_the_wrap_is_recorded() {
        let (bytes, lens) = numeric(1, Endianness::Big, &counter_values(40, 3, Some(32)));
        let field = build(&bytes, &lens, &[0; 40], Endianness::Big);
        let found = detect(&field).expect("contador com volta");
        let Some(DetectedRule::Counter(rule)) = found.rule else {
            panic!("regra de contador esperada");
        };
        assert_eq!((rule.step, rule.wrap), (Some(3), Some(32)));
    }

    #[test]
    fn given_two_sessions_each_growing_when_detecting_then_the_sequences_are_checked_per_session() {
        let values: Vec<(u64, usize)> = (0..20).map(|index| (1 + (index / 2) as u64, 8)).collect();
        let (bytes, lens) = numeric(2, Endianness::Big, &values);
        let sessions: Vec<u64> = (0..20).map(|index| (index % 2) as u64).collect();
        let field = build(&bytes, &lens, &sessions, Endianness::Big);
        // Em cada sessão a sequência é 1, 2, 3, ...: um contador, mesmo que a ordem global repita valores.
        assert!(detect(&field).is_some());
    }

    #[test]
    fn given_random_values_when_detecting_then_the_field_is_not_a_counter() {
        let mut next = noise(3);
        let values: Vec<(u64, usize)> = (0..200).map(|_| (u64::from(next()), 8)).collect();
        let (bytes, lens) = numeric(1, Endianness::Big, &values);
        let field = build(&bytes, &lens, &[0; 200], Endianness::Big);
        assert!(detect(&field).is_none());
    }

    #[test]
    fn given_a_value_that_alternates_when_detecting_then_the_field_is_not_a_counter() {
        let values: Vec<(u64, usize)> = (0..30).map(|index| ((index % 2) as u64, 8)).collect();
        let (bytes, lens) = numeric(1, Endianness::Big, &values);
        let field = build(&bytes, &lens, &[0; 30], Endianness::Big);
        assert!(detect(&field).is_none());
    }

    #[test]
    fn given_a_constant_value_when_detecting_then_the_field_is_not_a_counter() {
        let (bytes, lens) = numeric(2, Endianness::Big, &vec![(5, 8); 20]);
        let field = build(&bytes, &lens, &[0; 20], Endianness::Big);
        assert!(detect(&field).is_none());
    }

    #[test]
    fn given_too_few_messages_when_detecting_then_the_field_is_not_a_counter() {
        let (bytes, lens) = numeric(2, Endianness::Big, &counter_values(4, 1, None));
        let field = build(&bytes, &lens, &[0; 4], Endianness::Big);
        assert!(detect(&field).is_none());
    }
}
