//! Detector de campo volátil de texto: um texto que muda de uma sessão para outra e fica igual dentro de cada uma.
//!
//! É o caso do `endereço:porta` efêmero do próprio cliente num cabeçalho: nenhuma regra o recalcula, e o simulador
//! precisa ignorá-lo ao casar o pedido. A classe não leva regra.
//!
//! Aceita quando: o campo é texto imprimível; há pelo menos duas sessões, com valores diferentes entre elas; e pelo
//! menos uma sessão tem duas mensagens ou mais, todas com o mesmo valor (a repetição dentro da sessão é o que
//! separa o campo de uma string comum, que varia de mensagem para mensagem).

use std::collections::{BTreeMap, BTreeSet};

use camazotz_capture::SessionId;
use camazotz_spec::SemanticClass;

use crate::detect::{Candidate, FieldSamples};
use crate::framing::confidence_from_count;

/// Mínimo de sessões com valores diferentes.
const MIN_SESSIONS: usize = 2;

fn is_text(bytes: &[u8]) -> bool {
    let end = bytes.iter().rposition(|byte| *byte != 0).map_or(0, |last| last + 1);
    end > 0 && bytes[..end].iter().all(|byte| matches!(byte, 0x20..=0x7e))
}

pub(crate) fn detect(field: &FieldSamples<'_>) -> Option<Candidate> {
    if !field.samples.iter().all(|sample| is_text(sample.bytes)) {
        return None;
    }
    let mut by_session: BTreeMap<SessionId, Vec<&[u8]>> = BTreeMap::new();
    for sample in &field.samples {
        by_session.entry(sample.session).or_default().push(sample.bytes);
    }
    if by_session.len() < MIN_SESSIONS {
        return None;
    }
    let mut values = BTreeSet::new();
    let mut repeated = 0;
    for session_values in by_session.values() {
        let first = session_values[0];
        if session_values.iter().any(|value| *value != first) {
            return None;
        }
        values.insert(first);
        repeated += usize::from(session_values.len() > 1);
    }
    if values.len() < MIN_SESSIONS || repeated == 0 {
        return None;
    }
    let sessions = by_session.len();
    Some(Candidate {
        semantics: SemanticClass::Volatile,
        confidence: confidence_from_count(sessions + repeated),
        evidence: vec![format!(
            "text that changes per session ({} value(s) in {sessions} session(s)) and repeats within {repeated} of them",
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

    fn detect_in(items: &[&str], sessions: &[u64]) -> Option<Candidate> {
        let bytes: Vec<Vec<u8>> = items.iter().map(|item| item.as_bytes().to_vec()).collect();
        let lens = vec![30; bytes.len()];
        let field = build(&bytes, &lens, sessions, Endianness::Big);
        detect(&field)
    }

    #[test]
    fn given_an_address_that_is_stable_within_each_session_when_detecting_then_the_field_is_volatile() {
        let found = detect_in(
            &["10.0.0.7:51022", "10.0.0.7:51022", "10.0.0.7:51890", "10.0.0.7:51890"],
            &[1, 1, 2, 2],
        );
        assert_eq!(found.expect("volatile").semantics, SemanticClass::Volatile);
    }

    #[test]
    fn given_text_that_changes_within_a_session_when_detecting_then_the_field_is_not_volatile() {
        let found = detect_in(&["alpha", "bravo", "charlie", "delta"], &[1, 1, 2, 2]);
        assert!(found.is_none());
    }

    #[test]
    fn given_the_same_text_in_every_session_when_detecting_then_the_field_is_not_volatile() {
        let found = detect_in(&["10.0.0.7:5000", "10.0.0.7:5000", "10.0.0.7:5000"], &[1, 1, 2]);
        assert!(found.is_none());
    }

    #[test]
    fn given_a_single_session_when_detecting_then_the_field_is_not_volatile() {
        let found = detect_in(&["10.0.0.7:5000", "10.0.0.7:5000"], &[1, 1]);
        assert!(found.is_none());
    }

    #[test]
    fn given_one_message_per_session_when_detecting_then_the_field_is_not_volatile() {
        let found = detect_in(&["10.0.0.7:5000", "10.0.0.7:5001", "10.0.0.7:5002"], &[1, 2, 3]);
        assert!(found.is_none());
    }

    #[test]
    fn given_binary_bytes_that_change_per_session_when_detecting_then_the_field_is_not_volatile() {
        let bytes = vec![vec![0x01, 0x02], vec![0x01, 0x02], vec![0x03, 0x04], vec![0x03, 0x04]];
        let field = build(&bytes, &[8; 4], &[1, 1, 2, 2], Endianness::Big);
        assert!(detect(&field).is_none());
    }
}
