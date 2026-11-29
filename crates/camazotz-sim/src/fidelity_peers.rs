//! Fidelidade entre dois alvos: o primeiro é a referência, o segundo é o que se mede. Só N0 a N2 se medem pela rede
//! (resposta idêntica, equivalente e mesmo caminho na máquina de estados); N3 e N4 dependem do plano e ficam como
//! "não medidos".

use camazotz_spec::{DeviceRole, Direction, MessageRole, Spec};

use crate::diff::{DiffConfig, DiffError, collect_replies, reply_bytes};
use crate::diff_compare::Comparer;
use crate::diff_link::{Link, Reply};
use crate::diff_rules::match_type;
use crate::diff_state::compare_states;
use crate::fidelity::{ExchangeOutcome, FidelityReport, Level, Mode, StateDeviationNote, Tally, UNMATCHED_TYPE};

/// Pontua respostas já coletadas (uma por pedido) de dois alvos. `check_reference_echo` confere também o eco da
/// referência contra o pedido, para quando os dois lados são dispositivos sob teste.
pub fn score_peer_replies(
    spec: &Spec,
    requests: &[Vec<u8>],
    reference: &[Reply],
    candidate: &[Reply],
    check_reference_echo: bool,
) -> FidelityReport {
    let mut comparer = Comparer::new(spec);
    if check_reference_echo {
        comparer = comparer.checking_reference_echo();
    }
    let exchanges = requests.len().max(reference.len()).max(candidate.len());
    let state_divergences = compare_states(spec, requests, reference, candidate);
    let mut tally = Tally::default();
    let mut divergences = Vec::new();
    let mut deviations = Vec::new();
    for exchange in 0..exchanges {
        let request = requests.get(exchange).map(Vec::as_slice);
        let name = request
            .and_then(|bytes| match_type(spec, Direction::ClientToDevice, Some(MessageRole::Request), bytes))
            .map_or_else(|| UNMATCHED_TYPE.to_string(), |kind| kind.id.clone());
        let recorded = reference.get(exchange).and_then(reply_bytes);
        let simulated = candidate.get(exchange).and_then(reply_bytes);
        let comparison = comparer.compare(exchange, request, recorded, simulated);
        tally.record_exchange(&ExchangeOutcome {
            message_type: &name,
            classified: name != UNMATCHED_TYPE,
            // Os dois alvos foram sondados ao vivo: o silêncio dos dois é uma observação, não falta de gravação.
            both_silent: false,
            identical: recorded == simulated,
            equivalent: comparison.divergences.is_empty(),
        });
        divergences.extend(comparison.divergences);
        if spec.states.is_some() && request.is_some_and(|_| name != UNMATCHED_TYPE) {
            let diverged = state_divergences.iter().find(|found| found.exchange == exchange);
            tally.record(&name, Level::N2, diverged.is_none());
            if let Some(found) = diverged {
                deviations.push(StateDeviationNote {
                    exchange,
                    message_type: name.clone(),
                    state: found.reference_state.clone(),
                    kind: "diverged_from_reference".to_string(),
                });
            }
        }
    }
    let mut notes = Vec::new();
    if spec.states.is_none() {
        notes.push("N2 not measured: the specification has no state machine".to_string());
    }
    notes.push("N3 not measured: needs the simulator plan (run against a capture)".to_string());
    notes.push("N4 not measured: needs the simulator plan (run against a capture)".to_string());
    notes.push("request_keyed not measured: needs the simulator plan (run against a capture)".to_string());
    let (unpaired, unclassified) = tally.exchange_counts();
    let (total, by_type) = tally.finish();
    FidelityReport {
        mode: Mode::Targets,
        exchanges,
        unpaired,
        unclassified,
        total,
        by_type,
        state_deviations: deviations,
        fallbacks: Vec::new(),
        rhythm: Vec::new(),
        request_keyed: None,
        divergences,
        warnings: comparer.into_warnings(),
        notes,
        comparison: None,
    }
}

/// Envia `requests` aos dois alvos declarados em `config` (o primeiro é a referência) e pontua as respostas.
pub async fn run_fidelity_targets(
    spec: &Spec,
    requests: &[Vec<u8>],
    config: &DiffConfig,
) -> Result<FidelityReport, DiffError> {
    if spec.protocol.device_role != DeviceRole::Server {
        return Err(DiffError::UnsupportedDeviceRole);
    }
    let (reference, candidate) = tokio::join!(
        Link::connect(config.reference, config.options.clone()),
        Link::connect(config.candidate, config.options.clone()),
    );
    let reference = reference.map_err(DiffError::Reference)?;
    let candidate = candidate.map_err(DiffError::Candidate)?;
    let (reference, candidate) = tokio::join!(
        collect_replies(reference, requests),
        collect_replies(candidate, requests),
    );
    Ok(score_peer_replies(spec, requests, &reference, &candidate, false))
}
