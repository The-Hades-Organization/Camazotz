//! Medida de fidelidade do simulador contra a conversa gravada: um cliente sintético repete os pedidos gravados, na
//! ordem, e as respostas do plano (o mesmo que o simulador serve) são conferidas nível a nível.
//!
//! O plano roda em processo, sem soquete: o enquadramento do fluxo não é o que se mede aqui (o `diff` e o `accept`
//! cobrem o caminho de rede) e só o plano expõe o tipo casado, o estado e o nível de cada resposta.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use camazotz_spec::{Direction, FallbackReason, MessageRole, Spec};

use crate::data_plan::DataPlan;
use crate::diff_compare::{Comparer, Divergence};
use crate::error::SimError;
use crate::fidelity::{FallbackNote, FidelityReport, Level, Mode, StateDeviationNote, Tally, UNMATCHED_TYPE};
use crate::fidelity_rhythm::{Driver, Unprompted, measure_rhythm};
use crate::matcher::classify;
use crate::plan::Plan;
use crate::recording::Recording;
use crate::state::StatePolicy;

/// Variação aceita do ritmo medido, como fração (0,25 é 25%).
pub const DEFAULT_TOLERANCE: f64 = 0.25;

/// Como medir.
#[derive(Debug, Clone, Copy)]
pub struct MeasureOptions {
    /// Semente do sorteio do ritmo; a mesma semente repete a medida.
    pub seed: u64,
    /// Variação aceita do ritmo medido, como fração.
    pub tolerance: f64,
}

impl Default for MeasureOptions {
    fn default() -> Self {
        Self {
            seed: 0,
            tolerance: DEFAULT_TOLERANCE,
        }
    }
}

/// Um pedido gravado e a resposta que o dispositivo deu a ele.
struct Exchange {
    /// Instante do pedido desde o início da gravação.
    at: Duration,
    request: Vec<u8>,
    response: Option<Vec<u8>>,
}

/// Separa a gravação em trocas (pedido e resposta) e mensagens que o dispositivo mandou por conta própria.
fn split(spec: &Spec, recording: &Recording) -> (Vec<Exchange>, Vec<Unprompted>) {
    let mut exchanges: Vec<Exchange> = Vec::new();
    let mut unprompted = Vec::new();
    let mut elapsed = Duration::ZERO;
    for (index, message) in recording.messages().iter().enumerate() {
        elapsed += recording.delay_before(index);
        if message.direction == Direction::ClientToDevice {
            exchanges.push(Exchange {
                at: elapsed,
                request: message.bytes.clone(),
                response: None,
            });
            continue;
        }
        let kind = classify(&spec.messages, Direction::DeviceToClient, &message.bytes);
        let answers = kind.is_some_and(|kind| {
            spec.messages[kind].role == MessageRole::Response && spec.messages[kind].initiative.is_none()
        });
        match exchanges.last_mut() {
            Some(exchange) if answers && exchange.response.is_none() => exchange.response = Some(message.bytes.clone()),
            _ => unprompted.push(Unprompted {
                type_id: kind.map_or_else(|| UNMATCHED_TYPE.to_string(), |kind| spec.messages[kind].id.clone()),
                at: elapsed,
            }),
        }
    }
    (exchanges, unprompted)
}

/// Duração da gravação.
fn total_time(recording: &Recording) -> Duration {
    (0..recording.messages().len())
        .map(|index| recording.delay_before(index))
        .sum()
}

fn reason_text(reason: FallbackReason) -> String {
    serde_json::to_value(reason)
        .ok()
        .and_then(|value| value.as_str().map(str::to_string))
        .unwrap_or_default()
}

/// Mede o simulador contra a conversa gravada nos níveis N0 a N4.
pub fn measure_simulator(
    spec: Spec,
    recording: &Recording,
    options: MeasureOptions,
) -> Result<FidelityReport, SimError> {
    // Política branda: o desvio é registrado e o simulador segue, então um pedido fora da máquina não esconde os
    // seguintes.
    let plan = Plan::build(spec, recording)?.with_state_policy(StatePolicy::Lenient);
    let spec = plan.spec();
    let (exchanges, unprompted) = split(spec, recording);
    let data = DataPlan::build(spec);
    let mut tally = Tally::default();
    let mut comparer = Comparer::new(spec).skipping_timestamps();
    let mut driver = Driver::new(&plan, options);
    let mut deviations = Vec::new();
    let mut divergences: Vec<Divergence> = Vec::new();
    let mut fallbacks: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut written: BTreeSet<String> = BTreeSet::new();
    for (index, exchange) in exchanges.iter().enumerate() {
        let reply = driver.request(exchange.at, &exchange.request);
        let name = reply.request_type.clone().unwrap_or_else(|| UNMATCHED_TYPE.to_string());
        let simulated = reply.response.as_ref().map(|response| response.bytes.as_slice());
        let comparison = comparer.compare(index, Some(&exchange.request), exchange.response.as_deref(), simulated);
        let identical = simulated == exchange.response.as_deref();
        tally.record(&name, Level::N0, identical);
        tally.record(&name, Level::N1, identical || comparison.divergences.is_empty());
        divergences.extend(comparison.divergences);
        if let Some(trace) = &reply.trace {
            let accepted = trace.deviation.is_none();
            tally.record(&name, Level::N2, accepted);
            if let Some(kind) = trace.deviation {
                deviations.push(StateDeviationNote {
                    exchange: index,
                    message_type: name.clone(),
                    state: trace.before.clone(),
                    kind: kind.as_str().to_string(),
                });
            }
        }
        if let Some(reason) = reply
            .response
            .as_ref()
            .and_then(|response| response.fidelity.fallback_reason)
        {
            *fallbacks.entry((name.clone(), reason_text(reason))).or_default() += 1;
        }
        if let Some(data) = &data {
            let request_kind = classify(&spec.messages, Direction::ClientToDevice, &exchange.request);
            if let Some(kind) = request_kind {
                written.extend(data.written(kind, &exchange.request).into_keys());
            }
            let recorded_kind = exchange
                .response
                .as_deref()
                .and_then(|bytes| classify(&spec.messages, Direction::DeviceToClient, bytes).map(|kind| (kind, bytes)));
            if let Some((kind, recorded)) = recorded_kind.filter(|(kind, _)| data.reads(*kind)) {
                let expected = data.shown(kind, recorded);
                // Só conta como leitura depois de escrita a que mostra um valor que alguma escrita anterior tocou.
                if expected.keys().any(|key| written.contains(key)) {
                    let returned = simulated.map(|bytes| data.shown(kind, bytes));
                    tally.record(&name, Level::N3, returned.as_ref() == Some(&expected));
                }
            }
        }
    }
    let mut notes = Vec::new();
    let rhythm = measure_rhythm(
        driver.finish(total_time(recording)),
        recording,
        &unprompted,
        options,
        &mut tally,
        &mut notes,
    );
    if spec.states.is_none() {
        notes.push("N2 not measured: the specification has no state machine".to_string());
    }
    if data.is_none() {
        notes.push("N3 not measured: the specification has no write-to-read links".to_string());
    }
    if let Some(idle) = spec.timing.as_ref().and_then(|timing| timing.idle_timeout) {
        notes.push(format!(
            "idle timeout: the model has {:.0} ms and the simulator closes a silent session at that mark",
            idle.mean_ms
        ));
    }
    let (total, by_type) = tally.finish();
    Ok(FidelityReport {
        mode: Mode::Simulator,
        exchanges: exchanges.len(),
        total,
        by_type,
        state_deviations: deviations,
        fallbacks: fallbacks
            .into_iter()
            .map(|((message_type, reason), count)| FallbackNote {
                message_type,
                reason,
                count,
            })
            .collect(),
        rhythm,
        divergences,
        warnings: comparer.into_warnings(),
        notes,
        comparison: None,
    })
}
