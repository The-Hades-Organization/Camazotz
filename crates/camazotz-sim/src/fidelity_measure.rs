//! Medida de fidelidade do simulador contra a conversa gravada: um cliente sintético repete os pedidos gravados, na
//! ordem, e as respostas do plano (o mesmo que o simulador serve) são conferidas nível a nível.
//!
//! O plano roda em processo, sem soquete: o enquadramento do fluxo não é o que se mede aqui (o `diff` e o `accept`
//! cobrem o caminho de rede) e só o plano expõe o tipo casado, o estado e o nível de cada resposta.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use camazotz_spec::{Direction, FallbackReason, FieldRule, MessageRole, Spec};

use crate::data_plan::DataPlan;
use crate::diff_compare::{Comparer, Divergence};
use crate::error::SimError;
use crate::fidelity::{
    ExchangeOutcome, FallbackNote, FidelityReport, Level, Mode, StateDeviationNote, Tally, UNMATCHED_TYPE,
};
use crate::fidelity_keyed::measure_request_keyed;
use crate::fidelity_rhythm::{Driver, Unprompted, measure_rhythm};
use crate::matcher::classify_in;
use crate::plan::{Plan, answered_request};
use crate::recording::Recording;
use crate::state::StatePolicy;

/// Variação aceita do ritmo medido, como fração (0,25 é 25%).
pub const DEFAULT_TOLERANCE: f64 = 0.25;

/// Semente padrão da ordem embaralhada da métrica `request_keyed`; fixa para a medida ser repetível.
pub const DEFAULT_SHUFFLE_SEED: u64 = 0x5eed_c0de;

/// Como medir.
#[derive(Debug, Clone, Copy)]
pub struct MeasureOptions {
    /// Semente do sorteio do ritmo; a mesma semente repete a medida.
    pub seed: u64,
    /// Variação aceita do ritmo medido, como fração.
    pub tolerance: f64,
    /// Semente da ordem embaralhada em que `request_keyed` reapresenta os pedidos gravados.
    pub shuffle_seed: u64,
}

impl Default for MeasureOptions {
    fn default() -> Self {
        Self {
            seed: 0,
            tolerance: DEFAULT_TOLERANCE,
            shuffle_seed: DEFAULT_SHUFFLE_SEED,
        }
    }
}

/// Um pedido gravado e a resposta que o dispositivo deu a ele.
pub(crate) struct Exchange {
    /// Instante do pedido desde o início da gravação.
    pub(crate) at: Duration,
    /// Conexão do pedido: só uma resposta da mesma conexão o fecha.
    pub(crate) session: u64,
    pub(crate) request: Vec<u8>,
    pub(crate) response: Option<Vec<u8>>,
}

/// Quantos campos de eco do tipo da resposta repetem o campo do pedido; `None` quando o tipo da resposta não tem campo
/// de eco (nada liga as duas pelo conteúdo).
fn echo_matches(spec: &Spec, response_kind: usize, response: &[u8], request: &[u8]) -> Option<usize> {
    let response_type = &spec.messages[response_kind];
    let request_type = answered_request(spec, response_type, Some(request))?;
    let response_layout = response_type.resolved_layout(response)?;
    let request_layout = request_type.resolved_layout(request)?;
    let mut echoes = 0;
    let mut matches = 0;
    for field in &response_layout.fields {
        let Some(FieldRule::Echo(echo)) = field.rule else {
            continue;
        };
        echoes += 1;
        let Some(source) = request_layout.fields.get(echo.request_field) else {
            continue;
        };
        let sent = request.get(source.offset..source.offset + source.width);
        let received = response.get(field.offset..field.offset + field.width);
        matches += usize::from(sent.is_some() && sent == received);
    }
    (echoes > 0).then_some(matches)
}

/// O pedido ainda sem resposta com que a resposta gravada mais repete campos de eco (o mais recente, no empate): o
/// eco do id da transação decide entre pedidos em rajada. Sem campo de eco ou sem nenhum que case, quem decide é a
/// ordem.
fn pending_by_echo(
    spec: &Spec,
    exchanges: &[Exchange],
    session: u64,
    response_kind: usize,
    response: &[u8],
) -> Option<usize> {
    exchanges
        .iter()
        .enumerate()
        .filter(|(_, exchange)| exchange.session == session && exchange.response.is_none())
        .filter_map(|(index, exchange)| {
            echo_matches(spec, response_kind, response, &exchange.request)
                .filter(|matches| *matches > 0)
                .map(|matches| (matches, index))
        })
        .max()
        .map(|(_, index)| index)
}

/// O pedido ainda sem resposta (o mais recente) cujo id a resposta devolve num bloco TLV.
fn pending_by_block_echo(
    plan: &Plan,
    exchanges: &[Exchange],
    session: u64,
    response_kind: usize,
    response: &[u8],
) -> Option<usize> {
    exchanges.iter().rposition(|exchange| {
        exchange.session == session
            && exchange.response.is_none()
            && plan.echoes_request_block(response_kind, &exchange.request, response)
    })
}

/// Separa a gravação em trocas (pedido e resposta) e mensagens que o dispositivo mandou por conta própria.
fn split(plan: &Plan, recording: &Recording) -> (Vec<Exchange>, Vec<Unprompted>) {
    let spec = plan.spec();
    let mut exchanges: Vec<Exchange> = Vec::new();
    let mut unprompted = Vec::new();
    let mut elapsed = Duration::ZERO;
    let mut kinds: Vec<Option<usize>> = recording
        .messages()
        .iter()
        .map(|message| classify_in(spec, message.direction, &message.bytes))
        .collect();
    crate::plan::classify_unsigned_replies(spec, recording.messages(), &mut kinds);
    for (index, message) in recording.messages().iter().enumerate() {
        elapsed += recording.delay_before(index);
        if message.direction == Direction::ClientToDevice {
            exchanges.push(Exchange {
                at: elapsed,
                session: recording.session_of(index),
                request: message.bytes.clone(),
                response: None,
            });
            continue;
        }
        let kind = kinds[index];
        let answers = kind.is_some_and(|kind| {
            spec.messages[kind].role == MessageRole::Response && spec.messages[kind].initiative.is_none()
        });
        // Com respostas fora de ordem (rajada), o eco liga a resposta ao pedido dela; sem eco vale o último pedido da
        // conexão.
        let session = recording.session_of(index);
        let target = answers
            .then(|| {
                kind.and_then(|kind| {
                    pending_by_echo(spec, &exchanges, session, kind, &message.bytes)
                        .or_else(|| pending_by_block_echo(plan, &exchanges, session, kind, &message.bytes))
                })
                .or_else(|| {
                    exchanges
                        .iter()
                        .rposition(|exchange| exchange.session == session)
                        .filter(|last| exchanges[*last].response.is_none())
                })
            })
            .flatten();
        match target {
            Some(index) => exchanges[index].response = Some(message.bytes.clone()),
            None => unprompted.push(Unprompted {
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
    let (exchanges, unprompted) = split(&plan, recording);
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
        tally.record_exchange(&ExchangeOutcome {
            message_type: &name,
            classified: reply.request_type.is_some(),
            both_silent: simulated.is_none() && exchange.response.is_none(),
            identical: simulated == exchange.response.as_deref(),
            equivalent: comparison.divergences.is_empty(),
        });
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
            let request_kind = classify_in(spec, Direction::ClientToDevice, &exchange.request);
            if let Some(kind) = request_kind {
                written.extend(data.written(kind, &exchange.request).into_keys());
            }
            let recorded_kind = exchange
                .response
                .as_deref()
                .and_then(|bytes| classify_in(spec, Direction::DeviceToClient, bytes).map(|kind| (kind, bytes)));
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
    let request_keyed = measure_request_keyed(&plan, &exchanges, options);
    if request_keyed.is_none() {
        notes.push("request_keyed not measured: no exchange has a recorded response to compare with".to_string());
    }
    let (unpaired, unclassified) = tally.exchange_counts();
    let (total, by_type) = tally.finish();
    Ok(FidelityReport {
        mode: Mode::Simulator,
        exchanges: exchanges.len(),
        unpaired,
        unclassified,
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
        request_keyed,
        divergences,
        warnings: comparer.into_warnings(),
        notes,
        comparison: None,
    })
}
