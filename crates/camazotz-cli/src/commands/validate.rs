//! `camazotz diff`, `coverage` e `accept`: a validação do simulador contra o alvo e a captura.

use std::fmt::Write as _;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use camazotz_capture::{DeviceRole as CaptureRole, Direction};
use camazotz_infer::{Framing, LengthAnchor, LengthCounts, LengthEncoding};
use camazotz_sim::{
    AcceptanceReport, AsciiAnchor, CapturedMessage, CoverageReport, DiffConfig, DiffReport, Divergence, Expectation,
    LinkOptions, ListenConfig, ResponseFraming, ScriptStep, Target, UnexplainedReason, measure_coverage,
    run_acceptance, run_diff,
};
use camazotz_spec::{DeviceRole, Direction as SpecDirection, Spec};
use clap::Args;
use serde::Deserialize;

use crate::commands::simulate::load_spec;
use crate::dataset::Dataset;
use crate::error::CliError;
use crate::hex;
use crate::profile::TargetArgs;

/// Quantos itens de cada lista o texto mostra; o `--json` traz tudo.
const SHOWN_ITEMS: usize = 10;
const DEFAULT_RESPONSE_TIMEOUT_MS: u64 = 2000;
const DEFAULT_ACCEPT_TIMEOUT_MS: u64 = 30_000;

#[derive(Debug, Args)]
pub struct DiffArgs {
    /// Specification (JSON) produced by `infer`.
    #[arg(long, value_name = "FILE")]
    pub spec: PathBuf,
    /// Reference side (usually the real device), reached by dialing it.
    #[arg(long, value_name = "ADDR", requires = "b", conflicts_with_all = ["listen_a", "listen_b"])]
    pub a: Option<SocketAddr>,
    /// Candidate side (usually the simulator), reached by dialing it.
    #[arg(long, value_name = "ADDR", requires = "a", conflicts_with_all = ["listen_a", "listen_b"])]
    pub b: Option<SocketAddr>,
    /// Listen mode, for devices that dial the server: wait on this address for device A (the reference) to connect.
    /// The same requests are then sent to both devices. Needs --allow-active.
    #[arg(long, value_name = "ADDR", requires = "listen_b")]
    pub listen_a: Option<SocketAddr>,
    /// Listen mode: wait on this address for device B (the candidate) to connect.
    #[arg(long, value_name = "ADDR", requires = "listen_a")]
    pub listen_b: Option<SocketAddr>,
    /// Confirm that listen mode sends requests to the devices that dial in. Without it listen mode refuses to start.
    #[arg(long)]
    pub allow_active: bool,
    /// Listen mode: how long to wait for each device to connect.
    #[arg(long, value_name = "MS", default_value_t = DEFAULT_ACCEPT_TIMEOUT_MS)]
    pub accept_timeout_ms: u64,
    /// Capture (or relay recording) whose client requests are sent to both sides, in order. Its responses tell how
    /// responses are framed.
    #[arg(long, value_name = "FILE")]
    pub requests: PathBuf,
    #[command(flatten)]
    pub target: TargetArgs,
    #[command(flatten)]
    pub output: ReportArgs,
}

#[derive(Debug, Args)]
pub struct CoverageArgs {
    /// Specification (JSON) produced by `infer`.
    #[arg(long, value_name = "FILE")]
    pub spec: PathBuf,
    /// Capture, relay recording or JSON lines to measure.
    pub capture: PathBuf,
    #[command(flatten)]
    pub target: TargetArgs,
    #[command(flatten)]
    pub output: ReportArgs,
}

#[derive(Debug, Args)]
pub struct AcceptArgs {
    /// Specification (JSON) produced by `infer`.
    #[arg(long, value_name = "FILE")]
    pub spec: PathBuf,
    /// Client script (JSON lines): `{"request": "<hex>", "expect": {"response": "<hex>"}}` or
    /// `{"request": "<hex>", "expect": "silence"}`.
    #[arg(long, value_name = "FILE")]
    pub script: PathBuf,
    /// Target the script runs against.
    #[arg(long, value_name = "ADDR")]
    pub target: SocketAddr,
    /// Capture (or relay recording) that shows how responses are framed.
    #[arg(long, value_name = "FILE")]
    pub capture: PathBuf,
    #[command(flatten)]
    pub profile: TargetArgs,
    #[command(flatten)]
    pub output: ReportArgs,
}

/// Saída e limites comuns aos três comandos.
#[derive(Debug, Args)]
pub struct ReportArgs {
    /// Print the report as JSON.
    #[arg(long)]
    pub json: bool,
    /// Exit with code 3 when the result is below this percentage (0 to 100).
    #[arg(long, value_name = "PERCENT", value_parser = parse_percent)]
    pub min_percent: Option<f64>,
    /// How long to wait for a response before counting the target as silent.
    #[arg(long, value_name = "MS", default_value_t = DEFAULT_RESPONSE_TIMEOUT_MS)]
    pub response_timeout_ms: u64,
}

fn parse_percent(text: &str) -> Result<f64, String> {
    let value: f64 = text.parse().map_err(|_| format!("`{text}` is not a number"))?;
    if (0.0..=100.0).contains(&value) {
        Ok(value)
    } else {
        Err("expected a value from 0 to 100".to_string())
    }
}

pub(crate) fn capture_role(spec: &Spec) -> CaptureRole {
    match spec.protocol.device_role {
        DeviceRole::Server => CaptureRole::Server,
        DeviceRole::Client => CaptureRole::Client,
    }
}

/// Como as respostas do dispositivo terminam no fluxo, segundo a análise da captura.
pub(crate) fn response_framing(dataset: &Dataset) -> Result<ResponseFraming, CliError> {
    let decision = dataset
        .framing(Direction::FromDevice)
        .ok_or_else(|| CliError::failure("the capture has no device responses to learn the framing from"))?;
    match &decision.framing {
        Framing::Datagram => Ok(ResponseFraming::Datagram),
        Framing::FixedSize { size } => Ok(ResponseFraming::FixedSize { size: *size }),
        Framing::Delimiter { delimiter } => Ok(ResponseFraming::Delimiter {
            bytes: delimiter.clone(),
        }),
        Framing::LengthPrefix(prefix) => match prefix.encoding {
            LengthEncoding::Varint => Err(CliError::failure(
                "the responses use a variable-length size field, which this command cannot frame yet",
            )),
            LengthEncoding::Fixed { width, endianness } => {
                let adjust = match prefix.counts {
                    LengthCounts::WholeMessage => 0,
                    LengthCounts::BytesAfterField => isize::try_from(prefix.offset + usize::from(width))
                        .map_err(|err| CliError::failure(err.to_string()))?,
                };
                Ok(ResponseFraming::LengthPrefix {
                    offset: prefix.offset,
                    width: usize::from(width),
                    endianness,
                    adjust,
                })
            }
        },
        Framing::AsciiLength(length) => Ok(ResponseFraming::AsciiLength {
            anchor: match length.anchor {
                LengthAnchor::Fixed { offset } => AsciiAnchor::Fixed { offset },
                LengthAnchor::AfterSeparator { byte, count } => AsciiAnchor::AfterSeparator { byte, count },
                LengthAnchor::DigitToken { byte } => AsciiAnchor::DigitToken { byte },
            },
            digits: usize::from(length.digits),
            trailer: length.trailer,
        }),
        Framing::HeaderBlock(_) => Err(CliError::failure(
            "the responses use a header block with a sized body, which this command cannot frame yet",
        )),
        Framing::StatusByte(_) => Err(CliError::failure(
            "the responses are framed by status bytes, which this command cannot frame yet",
        )),
        Framing::None => Err(CliError::failure(
            "no framing could be detected for the device responses in the capture",
        )),
    }
}

pub(crate) fn link_options(framing: ResponseFraming, output: &ReportArgs) -> LinkOptions {
    let mut options = LinkOptions::new(framing);
    options.response_timeout = Duration::from_millis(output.response_timeout_ms);
    options
}

pub(crate) fn check_percent(what: &str, percent: Option<f64>, minimum: Option<f64>) -> Result<(), CliError> {
    let Some(minimum) = minimum else { return Ok(()) };
    match percent {
        Some(value) if value >= minimum => Ok(()),
        Some(value) => Err(CliError::check_failed(format!(
            "{what} is {value:.1}%, below the required {minimum:.1}%"
        ))),
        None => Err(CliError::check_failed(format!(
            "{what} could not be measured (nothing to compare)"
        ))),
    }
}

fn percent_text(percent: Option<f64>) -> String {
    percent.map_or_else(|| "n/a".to_string(), |value| format!("{value:.1}%"))
}

/// Modo de escuta: anuncia as portas, espera os dois dispositivos discarem e compara. O consentimento do modo ativo é
/// conferido antes de qualquer porta abrir.
async fn listen_diff(
    spec: &Spec,
    requests: &[Vec<u8>],
    args: &DiffArgs,
    reference: SocketAddr,
    candidate: SocketAddr,
    options: LinkOptions,
) -> Result<DiffReport, CliError> {
    let config = ListenConfig {
        reference,
        candidate,
        options,
        accept_timeout: Duration::from_millis(args.accept_timeout_ms),
        allow_active: args.allow_active,
    };
    let pair = config
        .bind(spec)
        .await
        .map_err(|err| CliError::failure(err.to_string()))?;
    let (listening_a, listening_b) = pair.local_addrs().map_err(|err| CliError::failure(err.to_string()))?;
    eprintln!("waiting for device A on {listening_a} and device B on {listening_b}");
    let outcome = pair
        .run(spec, requests)
        .await
        .map_err(|err| CliError::failure(err.to_string()))?;
    eprintln!(
        "device A connected from {}, device B from {}",
        outcome.reference_peer, outcome.candidate_peer
    );
    Ok(outcome.report)
}

pub async fn diff(args: &DiffArgs) -> Result<(), CliError> {
    let spec = load_spec(&args.spec)?;
    let profile = args.target.resolve(capture_role(&spec))?;
    let dataset = Dataset::load(&args.requests, &profile)?;
    let requests: Vec<Vec<u8>> = dataset
        .observed(SpecDirection::ClientToDevice)
        .map(|message| message.bytes.clone())
        .collect();
    if requests.is_empty() {
        return Err(CliError::failure("the capture has no client requests to send"));
    }
    let options = link_options(response_framing(&dataset)?, &args.output);
    let report = match (args.a, args.b, args.listen_a, args.listen_b) {
        (Some(a), Some(b), None, None) => {
            let transport = spec.protocol.transport;
            let config = DiffConfig {
                reference: Target { address: a, transport },
                candidate: Target { address: b, transport },
                options,
            };
            run_diff(&spec, &requests, &config)
                .await
                .map_err(|err| CliError::failure(err.to_string()))?
        }
        (None, None, Some(a), Some(b)) => listen_diff(&spec, &requests, args, a, b, options).await?,
        _ => return Err(CliError::usage("pass --a and --b, or --listen-a and --listen-b")),
    };
    if args.output.json {
        println!(
            "{}",
            report.to_json().map_err(|err| CliError::failure(err.to_string()))?
        );
    } else {
        print!("{}", render_diff(&report));
    }
    check_percent("equivalence", report.equivalent_percent, args.output.min_percent)
}

pub fn coverage(args: &CoverageArgs) -> Result<(), CliError> {
    let spec = load_spec(&args.spec)?;
    let profile = args.target.resolve(capture_role(&spec))?;
    let dataset = Dataset::load(&args.capture, &profile)?;
    let messages: Vec<CapturedMessage> = dataset
        .timeline
        .iter()
        .map(|message| CapturedMessage {
            direction: message.direction,
            bytes: message.bytes.clone(),
        })
        .collect();
    let report = measure_coverage(&spec, &messages);
    if args.output.json {
        println!(
            "{}",
            report.to_json().map_err(|err| CliError::failure(err.to_string()))?
        );
    } else {
        print!("{}", render_coverage(&report));
    }
    check_percent("coverage", report.explained_percent, args.output.min_percent)
}

pub async fn accept(args: &AcceptArgs) -> Result<(), CliError> {
    let spec = load_spec(&args.spec)?;
    let text = std::fs::read_to_string(&args.script).map_err(|err| CliError::context(args.script.display(), err))?;
    let script = parse_script(&text).map_err(|err| CliError::context(args.script.display(), err))?;
    let profile = args.profile.resolve(capture_role(&spec))?;
    let dataset = Dataset::load(&args.capture, &profile)?;
    let target = Target {
        address: args.target,
        transport: spec.protocol.transport,
    };
    let options = link_options(response_framing(&dataset)?, &args.output);
    let report = run_acceptance(&spec, &script, target, options)
        .await
        .map_err(|err| CliError::failure(err.to_string()))?;
    if args.output.json {
        println!(
            "{}",
            report.to_json().map_err(|err| CliError::failure(err.to_string()))?
        );
    } else {
        print!("{}", render_acceptance(&report));
    }
    if !report.completed {
        return Err(CliError::check_failed("the client session did not complete"));
    }
    check_percent("passed steps", report.passed_percent, args.output.min_percent)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScriptLine {
    request: String,
    expect: ExpectLine,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum ExpectLine {
    Response(String),
    Silence,
}

/// Lê o script: uma linha JSON por passo; linhas em branco são ignoradas.
pub fn parse_script(text: &str) -> Result<Vec<ScriptStep>, String> {
    let mut steps = Vec::new();
    for (index, line) in text.lines().enumerate().filter(|(_, line)| !line.trim().is_empty()) {
        let number = index + 1;
        let parsed: ScriptLine = serde_json::from_str(line).map_err(|err| format!("line {number}: {err}"))?;
        let request = hex::decode(&parsed.request).map_err(|err| format!("line {number}: request: {err}"))?;
        if request.is_empty() {
            return Err(format!("line {number}: the request is empty"));
        }
        let expect = match parsed.expect {
            ExpectLine::Silence => Expectation::Silence,
            ExpectLine::Response(text) => {
                Expectation::Response(hex::decode(&text).map_err(|err| format!("line {number}: response: {err}"))?)
            }
        };
        steps.push(ScriptStep { request, expect });
    }
    if steps.is_empty() {
        return Err("the script has no steps".to_string());
    }
    Ok(steps)
}

fn describe_divergence(divergence: &Divergence) -> String {
    let kind = serde_json::to_value(divergence.kind)
        .ok()
        .and_then(|value| value.as_str().map(str::to_string))
        .unwrap_or_default();
    let mut line = format!(
        "  #{} {}.{} ({kind})",
        divergence.exchange,
        divergence.message_type.as_deref().unwrap_or("?"),
        divergence.field
    );
    if let (Some(reference), Some(candidate)) = (&divergence.reference, &divergence.candidate) {
        let _ = write!(line, ": a={reference} b={candidate}");
    }
    if let Some(detail) = &divergence.detail {
        let _ = write!(line, " - {detail}");
    }
    line
}

pub fn render_diff(report: &DiffReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Compared {} request(s): {} equivalent ({})",
        report.total,
        report.equivalent,
        percent_text(report.equivalent_percent)
    );
    if !report.by_field.is_empty() {
        let _ = writeln!(out, "Divergences by field:");
        for entry in &report.by_field {
            let _ = writeln!(
                out,
                "  {}.{}: {}",
                entry.message_type.as_deref().unwrap_or("?"),
                entry.field,
                entry.count
            );
        }
        let _ = writeln!(
            out,
            "First divergences ({} of {}):",
            report.divergences.len().min(SHOWN_ITEMS),
            report.divergences.len()
        );
        for divergence in report.divergences.iter().take(SHOWN_ITEMS) {
            let _ = writeln!(out, "{}", describe_divergence(divergence));
        }
    }
    if !report.state_divergences.is_empty() {
        let _ = writeln!(out, "State divergences ({}):", report.state_divergences.len());
        for divergence in report.state_divergences.iter().take(SHOWN_ITEMS) {
            let _ = writeln!(
                out,
                "  #{} {}: reference {:?} in {}, candidate {:?} in {}",
                divergence.exchange,
                divergence.message_type,
                divergence.reference,
                divergence.reference_state,
                divergence.candidate,
                divergence.candidate_state
            );
        }
    }
    for warning in &report.warnings {
        let _ = writeln!(
            out,
            "Warning: {}.{}: {}",
            warning.message_type.as_deref().unwrap_or("?"),
            warning.field,
            warning.note
        );
    }
    out
}

pub fn render_coverage(report: &CoverageReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Explained {} of {} message(s) ({})",
        report.explained,
        report.total,
        percent_text(report.explained_percent)
    );
    for entry in &report.by_type {
        let _ = writeln!(out, "  {}: {}", entry.message_type, entry.messages);
    }
    if !report.unexplained.is_empty() {
        let _ = writeln!(
            out,
            "Unexplained ({} of {} shown):",
            report.unexplained.len().min(SHOWN_ITEMS),
            report.unexplained.len()
        );
        for message in report.unexplained.iter().take(SHOWN_ITEMS) {
            let why = match &message.reason {
                UnexplainedReason::NoMatchingType => "no matching type".to_string(),
                UnexplainedReason::FieldsOutsideRules {
                    message_type,
                    violations,
                } => {
                    let fields: Vec<&str> = violations.iter().map(|violation| violation.field.as_str()).collect();
                    format!("{message_type}: fields outside the rules ({})", fields.join(", "))
                }
            };
            let _ = writeln!(
                out,
                "  #{} {:?} {} byte(s) {}: {why}",
                message.index, message.direction, message.length, message.preview
            );
        }
    }
    out
}

pub fn render_acceptance(report: &AcceptanceReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Passed {} of {} step(s) ({}); session {}",
        report.passed,
        report.steps,
        percent_text(report.passed_percent),
        if report.completed { "completed" } else { "NOT completed" }
    );
    for failure in &report.failures {
        let _ = writeln!(out, "Step {} failed:", failure.step);
        for divergence in &failure.divergences {
            let _ = writeln!(out, "{}", describe_divergence(divergence));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_script_steps_with_response_and_silence() {
        let text =
            "{\"request\":\"0102\",\"expect\":{\"response\":\"ff\"}}\n\n{\"request\":\"03\",\"expect\":\"silence\"}\n";
        let steps = parse_script(text).unwrap();
        assert_eq!(steps.len(), 2);
        assert_eq!(steps[0].expect, Expectation::Response(vec![0xff]));
        assert_eq!(steps[1].expect, Expectation::Silence);
    }

    #[test]
    fn names_the_line_of_a_bad_script_step() {
        let error = parse_script("{\"request\":\"zz\",\"expect\":\"silence\"}").unwrap_err();
        assert!(error.starts_with("line 1"), "{error}");
    }

    #[test]
    fn rejects_an_empty_script_and_an_empty_request() {
        assert!(parse_script("\n").is_err());
        assert!(parse_script("{\"request\":\"\",\"expect\":\"silence\"}").is_err());
    }

    #[test]
    fn percent_must_be_between_zero_and_one_hundred() {
        assert!(parse_percent("95.5").is_ok());
        assert!(parse_percent("101").is_err());
        assert!(parse_percent("abc").is_err());
    }

    #[test]
    fn minimum_percent_decides_the_check() {
        assert!(check_percent("x", Some(90.0), Some(80.0)).is_ok());
        assert!(check_percent("x", Some(70.0), Some(80.0)).is_err());
        assert!(check_percent("x", None, Some(80.0)).is_err());
        assert!(check_percent("x", None, None).is_ok());
    }
}
