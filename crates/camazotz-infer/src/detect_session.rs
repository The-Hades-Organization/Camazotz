//! Detector de id de sessão: um valor que o dispositivo ou o cliente escolhe uma vez, que fica igual durante a sessão e
//! que a outra ponta repete, e que é diferente de uma sessão para outra.
//!
//! Olha a coluna inteira (mesma posição, largura e ordem dos bytes em todos os tipos do mesmo sentido), como o contador:
//! um id de sessão passa por mensagens de tipos diferentes. O zero não conta como valor da sessão: é o "ainda sem id" do
//! primeiro pedido, antes de o dispositivo atribuir o valor.
//!
//! Quem atribui sai do pareamento: o id é do dispositivo se uma resposta o traz e o pedido pareado não; é do cliente
//! se ele aparece nos pedidos e nenhuma resposta o traz sozinha.

use std::collections::{BTreeMap, BTreeSet};

use camazotz_spec::{SemanticClass, SessionIdRule, SessionOrigin};

use crate::detect::{Candidate, DetectedRule, FamilyValue, FieldSamples, is_decimal_text};

/// Mínimo de sessões com id.
const MIN_SESSIONS: usize = 2;

/// Mensagens do mesmo sentido, numa sessão, que mostram o valor repetido. Um id de transação de uma consulta só (DNS)
/// também é único por sessão e voltado pela resposta, mas não se repete: um id de sessão tem de aparecer em várias
/// mensagens do mesmo sentido.
const MIN_REPEATS: usize = 2;

/// Larguras aceitas, em bytes: 1 byte teria colisões entre sessões por acaso.
const WIDTHS: std::ops::RangeInclusive<usize> = 2..=8;

/// O valor de cada sessão (um só, diferente de zero), se a coluna tem essa forma.
fn session_values(family: &[FamilyValue]) -> Option<BTreeMap<u64, u64>> {
    let mut per_session: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
    for entry in family.iter().filter(|entry| entry.value != 0) {
        per_session.entry(entry.session.0).or_default().insert(entry.value);
    }
    let mut values = BTreeMap::new();
    for (session, set) in per_session {
        if set.len() != 1 {
            return None;
        }
        values.insert(session, *set.first()?);
    }
    Some(values)
}

/// Quem atribui o valor: `None` se as sessões discordam ou o pareamento não decide.
fn origin(field: &FieldSamples<'_>, values: &BTreeMap<u64, u64>, to_device: bool) -> Option<SessionOrigin> {
    let request_of = field.request_of?;
    let (requests, responses) = if to_device {
        (&field.family, &field.peer)
    } else {
        (&field.peer, &field.family)
    };
    let value_of_request: BTreeMap<usize, u64> = requests.iter().map(|entry| (entry.message, entry.value)).collect();
    let mut found: Option<SessionOrigin> = None;
    for (session, value) in values {
        let by_device = responses.iter().any(|entry| {
            entry.session.0 == *session
                && entry.value == *value
                && request_of
                    .get(&entry.message)
                    .and_then(|request| value_of_request.get(request))
                    .is_some_and(|sent| sent != value)
        });
        let by_client = requests
            .iter()
            .any(|entry| entry.session.0 == *session && entry.value == *value);
        let this = match (by_device, by_client) {
            (true, _) => SessionOrigin::Device,
            (false, true) => SessionOrigin::Client,
            (false, false) => return None,
        };
        if found.is_some_and(|previous| previous != this) {
            return None;
        }
        found = Some(this);
    }
    found
}

pub(crate) fn detect(field: &FieldSamples<'_>) -> Option<Candidate> {
    let to_device = field.to_device?;
    if field.variable || !WIDTHS.contains(&field.width) || field.samples.is_empty() {
        return None;
    }
    // Número em texto decimal (a porta efêmera do endpoint do cliente, por exemplo) é de outra classe: o id de sessão
    // binário é o que o simulador sabe gerar.
    if field.samples.iter().any(|sample| is_decimal_text(sample.bytes)) {
        return None;
    }
    // O campo do próprio tipo: só valores da coluna, nunca o zero.
    if field.values()?.contains(&0) {
        return None;
    }
    let values = session_values(&field.family)?;
    if values.len() < MIN_SESSIONS {
        return None;
    }
    let distinct: BTreeSet<u64> = values.values().copied().collect();
    if distinct.len() != values.len() {
        return None;
    }
    // A outra ponta repete o valor na mesma sessão.
    let repeated = values.iter().all(|(session, value)| {
        field
            .peer
            .iter()
            .any(|entry| entry.session.0 == *session && entry.value == *value)
    });
    if !repeated {
        return None;
    }
    // Sessões em que o valor se repete no próprio sentido: ao menos `MIN_SESSIONS` delas.
    let repeating = values
        .iter()
        .filter(|(session, value)| {
            field
                .family
                .iter()
                .filter(|entry| entry.session.0 == **session && entry.value == **value)
                .count()
                >= MIN_REPEATS
        })
        .count();
    if repeating < MIN_SESSIONS {
        return None;
    }
    let origin = origin(field, &values, to_device)?;
    let who = match origin {
        SessionOrigin::Client => "the client",
        SessionOrigin::Device => "the device",
    };
    Some(Candidate {
        semantics: SemanticClass::SessionId,
        confidence: crate::framing::confidence_from_count(values.len()),
        evidence: vec![format!(
            "one value per session in {} session(s), all different, repeated by the other side in the same session; \
             assigned by {who}",
            values.len()
        )],
        messages: field.evidence_messages(),
        rule: Some(DetectedRule::SessionId(SessionIdRule { origin })),
        weak: false,
    })
}

#[cfg(test)]
mod tests {
    use camazotz_capture::SessionId;
    use camazotz_spec::Endianness;

    use super::*;
    use crate::detect::testing::build;

    fn entry(message: usize, session: u64, value: u64) -> FamilyValue {
        FamilyValue {
            message,
            session: SessionId(session),
            value,
        }
    }

    /// Cada sessão `s` tem `per_session` mensagens no sentido do campo (índices `s * 100 + n`) e uma resposta pareada
    /// para cada uma (índices `+ 50`); o id é `base + s`, ou zero na primeira resposta quando `device_assigns`.
    struct Scenario {
        bytes: Vec<Vec<u8>>,
        sessions: Vec<u64>,
        messages: Vec<usize>,
        family: Vec<FamilyValue>,
        peer: Vec<FamilyValue>,
        request_of: BTreeMap<usize, usize>,
    }

    fn scenario(sessions: u64, per_session: usize, device_assigns: bool) -> Scenario {
        let mut result = Scenario {
            bytes: Vec::new(),
            sessions: Vec::new(),
            messages: Vec::new(),
            family: Vec::new(),
            peer: Vec::new(),
            request_of: BTreeMap::new(),
        };
        for session in 0..sessions {
            let id = 0x1000_0000 + session * 0x0101;
            for index in 0..per_session {
                let request = (session as usize) * 100 + index;
                let response = request + 50;
                result.request_of.insert(response, request);
                // Quem atribui o id manda zero no primeiro pedido e o valor depois.
                let sent = if device_assigns && index == 0 { 0 } else { id };
                result.peer.push(entry(response, session, id));
                result.family.push(entry(request, session, sent));
                if sent != 0 {
                    result.messages.push(request);
                    result.bytes.push((sent as u32).to_be_bytes().to_vec());
                    result.sessions.push(session);
                }
            }
        }
        result
    }

    fn run(scenario: &Scenario, to_device: bool) -> Option<Candidate> {
        let lens = vec![12; scenario.bytes.len()];
        let mut field = build(&scenario.bytes, &lens, &scenario.sessions, Endianness::Big);
        for (sample, message) in field.samples.iter_mut().zip(&scenario.messages) {
            sample.message = *message;
        }
        field.family = scenario.family.clone();
        field.peer = scenario.peer.clone();
        field.to_device = Some(to_device);
        field.request_of = Some(&scenario.request_of);
        detect(&field)
    }

    #[test]
    fn given_an_id_the_client_repeats_in_every_session_when_detecting_then_it_is_a_session_id() {
        let scenario = scenario(5, 4, false);
        let found = run(&scenario, true).expect("id de sessão");
        assert_eq!(found.semantics, SemanticClass::SessionId);
        assert_eq!(
            found.rule,
            Some(DetectedRule::SessionId(SessionIdRule {
                origin: SessionOrigin::Client
            }))
        );
    }

    #[test]
    fn given_an_id_first_seen_in_a_response_when_detecting_then_the_device_assigns_it() {
        let scenario = scenario(5, 4, true);
        let found = run(&scenario, true).expect("id de sessão");
        assert_eq!(
            found.rule,
            Some(DetectedRule::SessionId(SessionIdRule {
                origin: SessionOrigin::Device
            }))
        );
    }

    #[test]
    fn given_one_message_per_session_when_detecting_then_it_is_not_a_session_id() {
        // Um id de transação único por consulta (DNS) também é diferente em cada sessão e voltado na resposta.
        let scenario = scenario(8, 1, false);
        assert_eq!(run(&scenario, true), None);
    }

    #[test]
    fn given_the_same_value_in_every_session_when_detecting_then_it_is_not_a_session_id() {
        let mut scenario = scenario(5, 4, false);
        for bytes in &mut scenario.bytes {
            *bytes = vec![0, 0, 0, 7];
        }
        for entry in scenario.family.iter_mut().chain(&mut scenario.peer) {
            entry.value = 7;
        }
        assert_eq!(run(&scenario, true), None);
    }

    #[test]
    fn given_no_repetition_by_the_other_side_when_detecting_then_it_is_not_a_session_id() {
        let mut scenario = scenario(5, 4, false);
        scenario.peer.clear();
        assert_eq!(run(&scenario, true), None);
    }
}
