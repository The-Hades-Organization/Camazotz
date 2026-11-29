//! Detector de campo volátil de texto: um texto que muda de uma sessão para outra e fica igual dentro de cada uma.
//!
//! É o caso do `endereço:porta` efêmero do próprio cliente num cabeçalho: nenhuma regra o recalcula, e o simulador
//! precisa ignorá-lo ao casar o pedido. A classe não leva regra.
//!
//! Um token com forma de endpoint (IPv4, IPv6, IPv4 mapeado ou hostname, seguido de `:porta`) é volátil mesmo numa
//! captura de uma sessão só: o simulador conversa com um cliente de outro endereço, então o valor gravado nunca
//! deve entrar no casamento.
//!
//! Fora isso, aceita quando: o campo é texto imprimível; há pelo menos duas sessões, com valores diferentes entre elas; e pelo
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

/// Texto sem os zeros de preenchimento à direita.
fn trimmed(bytes: &[u8]) -> &[u8] {
    let end = bytes.iter().rposition(|byte| *byte != 0).map_or(0, |last| last + 1);
    &bytes[..end]
}

/// Porta decimal de 1 a 65535, sem sinal.
fn is_port(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 5
        && text.bytes().all(|byte| byte.is_ascii_digit())
        && text.parse::<u32>().is_ok_and(|port| (1..=65535).contains(&port))
}

fn is_ipv4(text: &str) -> bool {
    let parts: Vec<&str> = text.split('.').collect();
    parts.len() == 4
        && parts.iter().all(|part| {
            !part.is_empty()
                && part.len() <= 3
                && part.bytes().all(|byte| byte.is_ascii_digit())
                && part.parse::<u16>().is_ok_and(|n| n <= 255)
        })
}

/// Hostname: rótulos de letras, dígitos e `-`, separados por ponto, com ao menos uma letra (senão seria número, como
/// `1.2`) e com ponto ou sendo `localhost` (senão `id:42` seria endpoint), sem rótulo vazio nem começando ou terminando em `-`.
fn is_hostname(text: &str) -> bool {
    text.len() <= 253
        && (text.contains('.') || text == "localhost")
        && text.bytes().any(|byte| byte.is_ascii_alphabetic())
        && text.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

/// IPv6 entre colchetes ou nu, com `::` e/ou sufixo IPv4 (cobre `::ffff:a.b.c.d`).
fn is_ipv6(text: &str) -> bool {
    text.parse::<std::net::Ipv6Addr>().is_ok()
}

/// O token tem a forma `host:porta`, com host IPv4, IPv6 (`[..]:porta` ou nu), IPv4 mapeado ou hostname.
pub(crate) fn is_endpoint(token: &str) -> bool {
    if let Some(rest) = token.strip_prefix('[') {
        return rest
            .split_once("]:")
            .is_some_and(|(host, port)| is_ipv6(host) && is_port(port));
    }
    let Some((host, port)) = token.rsplit_once(':') else {
        return false;
    };
    // IPv6 sem colchetes: a porta é o último grupo e o resto precisa ser um IPv6 válido (`::ffff:10.0.0.7:5000`).
    is_port(port) && (is_ipv4(host) || is_hostname(host) || is_ipv6(host))
}

fn all_endpoints(field: &FieldSamples<'_>) -> bool {
    field
        .samples
        .iter()
        .all(|sample| std::str::from_utf8(trimmed(sample.bytes)).is_ok_and(is_endpoint))
}

/// Campo de texto cujo valor tem forma de endpoint. Roda antes do detector de constante: numa sessão só o endereço do
/// cliente parece constante, e mesmo assim pertence ao cliente gravado.
pub(crate) fn detect_endpoint(field: &FieldSamples<'_>) -> Option<Candidate> {
    if !field.samples.iter().all(|sample| is_text(sample.bytes)) {
        return None;
    }
    if !field.samples.is_empty() && all_endpoints(field) {
        return Some(Candidate {
            semantics: SemanticClass::Volatile,
            confidence: confidence_from_count(field.samples.len()),
            evidence: vec![
                "text shaped like an endpoint (host:port), which belongs to the client that was recorded".to_owned(),
            ],
            messages: field.evidence_messages(),
            rule: None,
            weak: false,
        });
    }
    None
}

/// Posição de um caractere na ordem de contagem alfanumérica: 0-9, depois a-z, depois A-Z (base 62).
fn base62_rank(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'z' => Some(byte - b'a' + 10),
        b'A'..=b'Z' => Some(byte - b'A' + 36),
        _ => None,
    }
}

/// Menor largura de um contador alfanumérico (abaixo disso um token curto cresceria por acaso).
const MIN_ALNUM_COUNTER_WIDTH: usize = 5;

/// Mínimo de amostras para um contador alfanumérico.
const MIN_ALNUM_COUNTER_SAMPLES: usize = 4;

/// Contador alfanumérico de largura fixa (um id de transação em base 62): todo valor é maior que o anterior na ordem
/// 0-9, a-z, A-Z, dentro de cada sessão, e há ao menos uma letra (um contador só de dígitos é de outro detector). O
/// valor não se recalcula pela mensagem anterior, então a classe é volátil e leva só a evidência.
pub(crate) fn detect_alnum_counter(field: &FieldSamples<'_>) -> Option<Candidate> {
    if field.variable
        || field.width < MIN_ALNUM_COUNTER_WIDTH
        || field.samples.len() < MIN_ALNUM_COUNTER_SAMPLES
        || field.samples.iter().any(|sample| sample.bytes.len() != field.width)
    {
        return None;
    }
    let mut by_session: BTreeMap<SessionId, Vec<Vec<u8>>> = BTreeMap::new();
    for sample in &field.samples {
        let ranks: Option<Vec<u8>> = sample.bytes.iter().copied().map(base62_rank).collect();
        by_session.entry(sample.session).or_default().push(ranks?);
    }
    let has_letter = field
        .samples
        .iter()
        .any(|sample| sample.bytes.iter().any(u8::is_ascii_alphabetic));
    let increasing = by_session
        .values()
        .all(|sequence| sequence.windows(2).all(|pair| pair[0] < pair[1]));
    (has_letter && increasing).then(|| Candidate {
        semantics: SemanticClass::Volatile,
        confidence: confidence_from_count(field.samples.len()),
        evidence: vec![format!(
            "alphanumeric counter: {} fixed-width value(s) growing in base-62 order within each session",
            field.samples.len()
        )],
        messages: field.evidence_messages(),
        rule: None,
        weak: false,
    })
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
        detect_endpoint(&field).or_else(|| detect(&field))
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
    fn given_endpoint_shaped_text_in_a_single_session_when_detecting_then_the_field_is_volatile() {
        for value in [
            "10.0.0.7:5000",
            "[2001:db8::1]:5000",
            "::ffff:10.0.0.7:5000",
            "client-1.lab.example:8080",
        ] {
            let found = detect_in(&[value, value], &[1, 1]);
            assert_eq!(found.expect(value).semantics, SemanticClass::Volatile, "{value}");
        }
    }

    #[test]
    fn given_text_that_only_resembles_an_endpoint_when_detecting_then_the_field_is_not_volatile() {
        for value in [
            "12:30",
            "1.2",
            "10.0.0.7",
            "10.0.0.300:5000",
            "host:0",
            "host:70000",
            "a..b:80",
            "-a.b:80",
            "1.2:80",
            "id:42",
        ] {
            assert!(detect_in(&[value, value], &[1, 1]).is_none(), "{value}");
        }
    }

    #[test]
    fn given_text_that_changes_within_a_session_when_detecting_then_the_field_is_not_volatile() {
        let found = detect_in(&["alpha", "bravo", "charlie", "delta"], &[1, 1, 2, 2]);
        assert!(found.is_none());
    }

    #[test]
    fn given_the_same_text_in_every_session_when_detecting_then_the_field_is_not_volatile() {
        let found = detect_in(&["session-x", "session-x", "session-x"], &[1, 1, 2]);
        assert!(found.is_none());
    }

    #[test]
    fn given_a_single_session_when_detecting_then_the_field_is_not_volatile() {
        let found = detect_in(&["session-x", "session-x"], &[1, 1]);
        assert!(found.is_none());
    }

    #[test]
    fn given_one_message_per_session_when_detecting_then_the_field_is_not_volatile() {
        let found = detect_in(&["session-a", "session-b", "session-c"], &[1, 2, 3]);
        assert!(found.is_none());
    }

    #[test]
    fn given_binary_bytes_that_change_per_session_when_detecting_then_the_field_is_not_volatile() {
        let bytes = vec![vec![0x01, 0x02], vec![0x01, 0x02], vec![0x03, 0x04], vec![0x03, 0x04]];
        let field = build(&bytes, &[8; 4], &[1, 1, 2, 2], Endianness::Big);
        assert!(detect(&field).is_none());
    }

    fn alnum_in(items: &[&str], sessions: &[u64]) -> Option<Candidate> {
        let bytes: Vec<Vec<u8>> = items.iter().map(|item| item.as_bytes().to_vec()).collect();
        let lens = vec![30; bytes.len()];
        detect_alnum_counter(&build(&bytes, &lens, sessions, Endianness::Big))
    }

    #[test]
    fn given_a_base62_counter_growing_within_the_session_then_the_field_is_volatile() {
        let items = ["770402", "77040p", "77040Q", "77041c", "77041w", "77042a"];
        let found = alnum_in(&items, &[1; 6]).expect("volatile");
        assert_eq!(found.semantics, SemanticClass::Volatile);
    }

    #[test]
    fn given_alphanumeric_values_that_do_not_grow_then_they_are_not_a_counter() {
        let items = ["770402", "77040p", "77040a", "77041c", "77041w", "77042a"];
        assert!(alnum_in(&items, &[1; 6]).is_none());
    }

    #[test]
    fn given_a_decimal_sequence_then_the_alphanumeric_counter_does_not_apply() {
        let items = ["770402", "770403", "770404", "770405", "770406", "770407"];
        assert!(alnum_in(&items, &[1; 6]).is_none());
    }

    #[test]
    fn given_too_few_values_then_the_alphanumeric_counter_does_not_apply() {
        assert!(alnum_in(&["77040a", "77040b", "77040c"], &[1; 3]).is_none());
    }
}
