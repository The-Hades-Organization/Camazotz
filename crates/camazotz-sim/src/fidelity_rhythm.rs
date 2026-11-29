//! N4: ritmo das mensagens que o dispositivo manda por conta própria, medido em tempo virtual. O plano e a agenda
//! rodam sem dormir: o relógio é um instante que avança até o próximo vencimento, então a medida é instantânea e
//! repetível com a mesma semente.

use std::collections::BTreeMap;
use std::time::{Duration, Instant as StdInstant};

use camazotz_spec::Direction;
use tokio::time::Instant;

use crate::fidelity::{Level, RhythmNote, Tally};
use crate::fidelity_measure::MeasureOptions;
use crate::plan::Plan;
use crate::recording::Recording;
use crate::schedule::Runtime;
use crate::timing::TimingMode;

/// Limite de vencimentos por medida: protege contra um ritmo de intervalo zero que nunca avançaria.
const MAX_STEPS: usize = 200_000;

/// Mensagem que o dispositivo mandou sem pedido, com o instante (desde o início da gravação).
#[derive(Debug, Clone)]
pub(crate) struct Unprompted {
    pub type_id: String,
    pub at: Duration,
}

/// Instantes por tipo.
fn by_type(items: impl IntoIterator<Item = (String, Duration)>) -> BTreeMap<String, Vec<Duration>> {
    let mut map: BTreeMap<String, Vec<Duration>> = BTreeMap::new();
    for (type_id, at) in items {
        map.entry(type_id).or_default().push(at);
    }
    map
}

/// Intervalo médio entre mensagens, em milissegundos; com uma só, o instante dela.
fn pace_ms(times: &[Duration]) -> Option<f64> {
    match times {
        [] => None,
        [only] => Some(only.as_secs_f64() * 1000.0),
        [first, .., last] => Some((last.as_secs_f64() - first.as_secs_f64()) * 1000.0 / (times.len() - 1) as f64),
    }
}

/// Roda o plano e a agenda em tempo virtual sobre os pedidos gravados e devolve o que o simulador mandou sozinho.
fn simulate(plan: &Plan, recording: &Recording, options: MeasureOptions) -> Vec<Unprompted> {
    let begin = StdInstant::now();
    let runtime_begin = Instant::from_std(begin);
    let mut runtime = Runtime::new(plan, TimingMode::Recorded, options.seed, runtime_begin, &[]);
    let mut state = if runtime.drives_periodic() {
        plan.new_session_scheduled()
    } else {
        plan.new_session()
    };
    plan.begin(&mut state, begin);
    let mut sent = Vec::new();
    let mut steps = 0usize;
    let mut elapsed = Duration::ZERO;
    let mut pump = |state: &mut _, runtime: &mut Runtime, until: Duration, sent: &mut Vec<Unprompted>| {
        let limit = begin + until;
        loop {
            steps += 1;
            let recorded = plan.next_initiative_at(state);
            let periodic = runtime.next_at().map(Instant::into_std);
            let Some(next) = [recorded, periodic].into_iter().flatten().min() else {
                break;
            };
            if next > limit || steps > MAX_STEPS {
                break;
            }
            let at = next.saturating_duration_since(begin);
            for item in plan.due_initiatives(state, next) {
                sent.push(Unprompted {
                    type_id: item.response.type_id,
                    at,
                });
            }
            for item in runtime.due(plan, state, &[], Instant::from_std(next)) {
                sent.push(Unprompted {
                    type_id: item.response.type_id,
                    at,
                });
            }
        }
    };
    for (index, message) in recording.messages().iter().enumerate() {
        elapsed += recording.delay_before(index);
        if message.direction != Direction::ClientToDevice {
            continue;
        }
        pump(&mut state, &mut runtime, elapsed, &mut sent);
        plan.note_request(&mut state, begin + elapsed);
        plan.respond(&mut state, &message.bytes);
    }
    pump(&mut state, &mut runtime, elapsed, &mut sent);
    sent
}

/// Mede o ritmo das mensagens espontâneas gravadas contra o do simulador e registra o N4 em `tally`.
pub(crate) fn measure_rhythm(
    plan: &Plan,
    recording: &Recording,
    recorded: &[Unprompted],
    options: MeasureOptions,
    tally: &mut Tally,
    notes: &mut Vec<String>,
) -> Vec<RhythmNote> {
    if recorded.is_empty() {
        notes.push("N4 not measured: the recording has no unprompted device messages".to_string());
        return Vec::new();
    }
    let total: Duration = (0..recording.messages().len())
        .map(|index| recording.delay_before(index))
        .sum();
    if total.is_zero() {
        notes.push("N4 not measured: the recording has no timestamps".to_string());
        return Vec::new();
    }
    let simulated = by_type(
        simulate(plan, recording, options)
            .into_iter()
            .map(|item| (item.type_id, item.at)),
    );
    let recorded = by_type(recorded.iter().map(|item| (item.type_id.clone(), item.at)));
    let tolerance = options.tolerance;
    let mut types: Vec<&String> = recorded.keys().chain(simulated.keys()).collect();
    types.sort();
    types.dedup();
    let mut result = Vec::new();
    for type_id in types {
        let rec = recorded.get(type_id).map_or(&[][..], Vec::as_slice);
        let sim = simulated.get(type_id).map_or(&[][..], Vec::as_slice);
        let (r, s) = (rec.len(), sim.len());
        let slack = ((tolerance * r as f64).ceil() as usize).max(1);
        let count_ok = r.abs_diff(s) <= slack;
        let (recorded_ms, simulated_ms) = (pace_ms(rec), pace_ms(sim));
        let pace_ok = match (recorded_ms, simulated_ms) {
            (Some(a), Some(b)) if r == 1 => (a - b).abs() <= (tolerance * a).max(1000.0),
            (Some(a), Some(b)) => (a - b).abs() <= tolerance * a,
            (None, None) => true,
            _ => false,
        };
        let within = count_ok && pace_ok;
        let applicable = if r > 0 { r } else { s };
        tally.add(type_id, Level::N4, applicable, if within { r.min(s) } else { 0 });
        result.push(RhythmNote {
            message_type: type_id.clone(),
            recorded_count: r,
            simulated_count: s,
            recorded_ms,
            simulated_ms,
            within_tolerance: within,
        });
    }
    result
}
