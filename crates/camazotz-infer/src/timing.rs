//! Modelo de tempo: intervalo de cada tipo, tempo de resposta, silêncio antes do fechamento e atraso de reconexão,
//! medidos dos instantes das mensagens da captura.
//!
//! A análise de tipos não guarda horário; quem lê a captura entrega os instantes por índice de mensagem (a ordem de
//! evidência de [`TypeAnalysis`], fluxo por fluxo) e, quando a fonte mostra o fechamento da sessão, o instante dele.

use std::collections::BTreeMap;

use camazotz_capture::SessionId;
use camazotz_spec::{DurationStats, TimingModel, TypeTiming};

use crate::message_types::TypeAnalysis;

/// Medidas de intervalo que um tipo precisa ter para o ritmo dele valer (dois intervalos = três mensagens).
pub const MIN_INTERVAL_SAMPLES: usize = 2;

const NS_PER_MS: f64 = 1_000_000.0;

/// Instante em que uma sessão foi vista fechar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionClose {
    pub session: SessionId,
    pub at_ns: u64,
}

fn ms_between(from: u64, to: u64) -> Option<f64> {
    to.checked_sub(from).map(|nanos| nanos as f64 / NS_PER_MS)
}

/// Infere o modelo de tempo. `times_ns[i]` é o instante da mensagem `i` (`None` quando a fonte não tem horário).
/// `None` quando nenhuma medida saiu: sem horários, ou sem repetição que meça ritmo.
pub fn infer_timing(types: &TypeAnalysis, times_ns: &[Option<u64>], closes: &[SessionClose]) -> Option<TimingModel> {
    let time_of = |index: usize| times_ns.get(index).copied().flatten();
    let mut model = TimingModel::default();
    for kind in &types.types {
        let mut by_session: BTreeMap<SessionId, Vec<u64>> = BTreeMap::new();
        for &index in &kind.messages {
            if let (Some(at), Some(message)) = (time_of(index), types.messages.get(index)) {
                by_session.entry(message.session).or_default().push(at);
            }
        }
        let mut gaps = Vec::new();
        for instants in by_session.values_mut() {
            instants.sort_unstable();
            gaps.extend(instants.windows(2).filter_map(|pair| ms_between(pair[0], pair[1])));
        }
        let interval = (gaps.len() >= MIN_INTERVAL_SAMPLES)
            .then(|| DurationStats::from_samples(&gaps))
            .flatten();
        let latencies: Vec<f64> = kind
            .responds_to
            .iter()
            .flat_map(|pairing| pairing.links().flat_map(|(_, pairs)| pairs))
            .filter_map(|&(request, response)| ms_between(time_of(request)?, time_of(response)?))
            .collect();
        let response_time = DurationStats::from_samples(&latencies);
        if interval.is_some() || response_time.is_some() {
            model.types.push(TypeTiming {
                message: kind.id.clone(),
                interval,
                response_time,
            });
        }
    }

    // Primeira e última mensagem de cada sessão: o fechamento e a reconexão saem daí.
    let mut spans: BTreeMap<SessionId, (u64, u64)> = BTreeMap::new();
    for (index, message) in types.messages.iter().enumerate() {
        if let Some(at) = time_of(index) {
            let span = spans.entry(message.session).or_insert((at, at));
            span.0 = span.0.min(at);
            span.1 = span.1.max(at);
        }
    }
    let close_of = |session: SessionId| {
        closes
            .iter()
            .find(|close| close.session == session)
            .map(|close| close.at_ns)
    };
    let silences: Vec<f64> = spans
        .iter()
        .filter_map(|(session, (_, last))| ms_between(*last, close_of(*session)?))
        .collect();
    model.idle_timeout = DurationStats::from_samples(&silences);

    // Sessões em ordem de começo; só conta a que começa depois de a anterior terminar (sem sobreposição).
    let mut ordered: Vec<(SessionId, (u64, u64))> = spans.into_iter().collect();
    ordered.sort_by_key(|(_, (first, _))| *first);
    let reconnects: Vec<f64> = ordered
        .windows(2)
        .filter_map(|pair| {
            let (before, (_, last)) = pair[0];
            let end = close_of(before).unwrap_or(last).max(last);
            ms_between(end, pair[1].1.0)
        })
        .collect();
    model.reconnect_delay = DurationStats::from_samples(&reconnects);

    (!model.is_empty()).then_some(model)
}
