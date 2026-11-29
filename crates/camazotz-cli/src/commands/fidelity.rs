//! `camazotz fidelity`: mede o simulador (ou dois alvos reais) nos níveis N0 a N4 e compara com uma medida anterior.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use camazotz_sim::{
    Baseline, DEFAULT_SHUFFLE_SEED, DiffConfig, FidelityReport, LinkOptions, ListenConfig, MeasureOptions, Target,
    measure_simulator, run_fidelity_targets, score_peer_replies,
};
use camazotz_spec::{Direction as SpecDirection, Spec};
use clap::Args;

use crate::commands::simulate::load_spec;
use crate::commands::validate::{ReportArgs, capture_role, check_percent, link_options, response_framing};
use crate::dataset::Dataset;
use crate::error::CliError;
use crate::profile::TargetArgs;

const DEFAULT_ACCEPT_TIMEOUT_MS: u64 = 30_000;
const DEFAULT_TOLERANCE_PERCENT: f64 = 25.0;

#[derive(Debug, Args)]
pub struct FidelityArgs {
    /// Specification (JSON) produced by `infer`.
    #[arg(long, value_name = "FILE")]
    pub spec: PathBuf,
    /// Capture or relay recording. Alone, it is the conversation the simulator is measured against; with --a/--b or
    /// --listen-a/--listen-b, its client requests are sent to the two targets.
    #[arg(value_name = "CAPTURE")]
    pub capture: PathBuf,
    /// Measure two real targets instead of the simulator: the reference (usually the real device), reached by dialing.
    #[arg(long, value_name = "ADDR", requires = "b", conflicts_with_all = ["listen_a", "listen_b"])]
    pub a: Option<SocketAddr>,
    /// The target measured against the reference, reached by dialing it.
    #[arg(long, value_name = "ADDR", requires = "a", conflicts_with_all = ["listen_a", "listen_b"])]
    pub b: Option<SocketAddr>,
    /// Listen mode, for devices that dial the server: wait on this address for device A (the reference). Needs
    /// --allow-active.
    #[arg(long, value_name = "ADDR", requires = "listen_b")]
    pub listen_a: Option<SocketAddr>,
    /// Listen mode: wait on this address for device B.
    #[arg(long, value_name = "ADDR", requires = "listen_a")]
    pub listen_b: Option<SocketAddr>,
    /// Confirm that listen mode sends requests to the devices that dial in. Without it listen mode refuses to start.
    #[arg(long)]
    pub allow_active: bool,
    /// Listen mode: how long to wait for each device to connect.
    #[arg(long, value_name = "MS", default_value_t = DEFAULT_ACCEPT_TIMEOUT_MS)]
    pub accept_timeout_ms: u64,
    /// JSON report of an earlier run (`--json`) to compare with.
    #[arg(long, value_name = "FILE")]
    pub baseline: Option<PathBuf>,
    /// Exit with code 3 when a level fell against the baseline.
    #[arg(long, requires = "baseline")]
    pub fail_on_regression: bool,
    /// How far the simulated rhythm of unprompted messages may stray from the recorded one (N4).
    #[arg(long, value_name = "PERCENT", default_value_t = DEFAULT_TOLERANCE_PERCENT)]
    pub timing_tolerance: f64,
    /// Seed of the simulated rhythm; the same seed repeats the measurement.
    #[arg(long, value_name = "N", default_value_t = 0)]
    pub seed: u64,
    /// Seed of the shuffled order in which the `request_keyed` metric replays the recorded requests (written
    /// `--shuffle=SEED`). The metric is always measured with a fixed default seed; the bare flag keeps it.
    #[arg(long, value_name = "SEED", num_args = 0..=1, require_equals = true)]
    pub shuffle: Option<Option<u64>>,
    #[command(flatten)]
    pub target: TargetArgs,
    #[command(flatten)]
    pub output: ReportArgs,
}

/// Modo de escuta: anuncia as portas, espera os dois dispositivos discarem e pontua as respostas.
async fn listen_fidelity(
    spec: &Spec,
    requests: &[Vec<u8>],
    args: &FidelityArgs,
    addresses: (SocketAddr, SocketAddr),
    options: LinkOptions,
) -> Result<FidelityReport, CliError> {
    let config = ListenConfig {
        reference: addresses.0,
        candidate: addresses.1,
        options,
        accept_timeout: Duration::from_millis(args.accept_timeout_ms),
        allow_active: args.allow_active,
    };
    let failure = |err: camazotz_sim::DiffError| CliError::failure(err.to_string());
    let pair = config.bind(spec).await.map_err(failure)?;
    let (listening_a, listening_b) = pair.local_addrs().map_err(failure)?;
    eprintln!("waiting for device A on {listening_a} and device B on {listening_b}");
    let replies = pair.collect(spec, requests).await.map_err(failure)?;
    eprintln!(
        "device A connected from {}, device B from {}",
        replies.reference_peer, replies.candidate_peer
    );
    Ok(score_peer_replies(
        spec,
        &replies.requests,
        &replies.first,
        &replies.second,
        true,
    ))
}

pub async fn run(args: &FidelityArgs) -> Result<(), CliError> {
    if !(args.timing_tolerance.is_finite() && args.timing_tolerance >= 0.0) {
        return Err(CliError::usage(
            "--timing-tolerance expects a percentage of zero or more",
        ));
    }
    let spec = load_spec(&args.spec)?;
    let profile = args.target.resolve(capture_role(&spec))?;
    let dataset = Dataset::load(&args.capture, &profile)?;
    let mut report = match (args.a, args.b, args.listen_a, args.listen_b) {
        (None, None, None, None) => {
            let options = MeasureOptions {
                seed: args.seed,
                tolerance: args.timing_tolerance / 100.0,
                shuffle_seed: args.shuffle.flatten().unwrap_or(DEFAULT_SHUFFLE_SEED),
            };
            measure_simulator(spec, &dataset.recording()?, options).map_err(|err| CliError::failure(err.to_string()))?
        }
        (a, b, listen_a, listen_b) => {
            let requests: Vec<Vec<u8>> = dataset
                .observed(SpecDirection::ClientToDevice)
                .map(|message| message.bytes.clone())
                .collect();
            if requests.is_empty() {
                return Err(CliError::failure("the capture has no client requests to send"));
            }
            let options = link_options(response_framing(&dataset)?, &args.output);
            match (a, b, listen_a, listen_b) {
                (Some(a), Some(b), None, None) => {
                    let transport = spec.protocol.transport;
                    let config = DiffConfig {
                        reference: Target { address: a, transport },
                        candidate: Target { address: b, transport },
                        options,
                    };
                    run_fidelity_targets(&spec, &requests, &config)
                        .await
                        .map_err(|err| CliError::failure(err.to_string()))?
                }
                (None, None, Some(a), Some(b)) => listen_fidelity(&spec, &requests, args, (a, b), options).await?,
                _ => return Err(CliError::usage("pass --a and --b, or --listen-a and --listen-b")),
            }
        }
    };
    if let Some(path) = &args.baseline {
        let text = std::fs::read_to_string(path).map_err(|err| CliError::context(path.display(), err))?;
        let baseline = Baseline::from_json(&text).map_err(|err| CliError::context(path.display(), err))?;
        report = report.compared_to(&baseline);
    }
    if args.output.json {
        println!(
            "{}",
            report.to_json().map_err(|err| CliError::failure(err.to_string()))?
        );
    } else {
        print!("{}", report.to_markdown());
    }
    // Zero trocas medidas é aviso; nenhum nível medido é erro com código próprio, para o script não tomar o vazio por
    // fidelidade perfeita.
    if report.no_exchange_measured() {
        eprintln!("warning: no request/response exchange was measured; N0 and N1 say nothing about this capture");
    }
    if report.nothing_measured() {
        return Err(CliError::nothing_measured(
            "nothing was measured: no level applied to this capture (does it hold client requests with recorded \
             responses, and does the specification describe them?)",
        ));
    }
    if args.fail_on_regression && report.regressed() {
        return Err(CliError::check_failed("a fidelity level fell against the baseline"));
    }
    check_percent(
        "lowest fidelity level",
        report.lowest_percent(),
        args.output.min_percent,
    )
}
