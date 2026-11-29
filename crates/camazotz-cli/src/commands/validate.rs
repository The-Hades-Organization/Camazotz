//! `camazotz diff`, `coverage` e `accept`: a validação do simulador contra o alvo e a captura.

use std::fmt::Write as _;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use camazotz_capture::{DeviceRole as CaptureRole, Direction};
use camazotz_infer::{Framing, LengthAnchor, LengthCounts, LengthEncoding};
use camazotz_sim::{
    AcceptanceReport, AsciiAnchor, CapturedMessage, CoverageReport, DiffConfig, DiffReport, Divergence, Expectation,
    LinkOptions, ResponseFraming, ScriptStep, Target, UnexplainedReason, measure_coverage, run_acceptance, run_diff,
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

#[derive(Debug, Args)]
pub struct DiffArgs {
    /// Specification (JSON) produced by `infer`.
    #[arg(long, value_name = "FILE")]
    pub spec: PathBuf,
    /// Reference side (usually the real device).
    #[arg(long, value_name = "ADDR")]
    pub a: SocketAddr,
    /// Candidate side (usually the simulator).
    #[arg(long, value_name = "ADDR")]
    pub b: SocketAddr,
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

fn capture_role(spec: &Spec) -> CaptureRole {
    match spec.protocol.device_role {
        DeviceRole::Server => CaptureRole::Server,
        DeviceRole::Client => CaptureRole::Client,
    }
}

/// Como as respostas do dispositivo terminam no fluxo, segundo a análise da captura.
fn response_framing(dataset: &Dataset) -> Result<ResponseFraming, CliError> {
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
            },
            digits: usize::from(length.digits),
            trailer: length.trailer,
        }),
        Framing::None => Err(CliError::failure(
            "no framing could be detected for the device responses in the capture",
        )),
    }
}

fn link_options(framing: ResponseFraming, output: &ReportArgs) -> LinkOptions {
    let mut options = LinkOptions::new(framing);
    options.response_timeout = Duration::from_millis(output.response_timeout_ms);
    options
}

fn check_percent(what: &str, percent: Option<f64>, minimum: Option<f64>) -> Result<(), CliError> {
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
    let transport = spec.protocol.transport;
    let config = DiffConfig {
        reference: Target {
            address: args.a,
            transport,
        },
        candidate: Target {
            address: args.b,
            transport,
        },
        options: link_options(response_framing(&dataset)?, &args.output),
    };
    let report = run_diff(&spec, &requests, &config)
        .await
        .map_err(|err| CliError::failure(err.to_string()))?;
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
